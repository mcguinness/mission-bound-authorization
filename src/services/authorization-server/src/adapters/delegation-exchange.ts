/**
 * @spec mission#delegation, mission#designation, mission#delegation-constraints
 * (#869, #1268, D449): same-Mission delegation by designation.
 *
 * Two RFC 8693 exchanges. At a designation, the holder of a Mission-bound access
 * token (the approved agent, or the delegate the accounting records as its
 * current actor) proves possession of the token's key and names another client
 * as `audience`; the result is a designation: `aud` and `may_act` name that
 * client, no `cnf`, no `act`, a short life within its source, never usable for
 * resource access. At a delegated exchange (the redemption), the named client
 * presents the designation, authenticates, and proves its own key; the result
 * is a delegated token bound to that key, its authority narrowed per entry at
 * the accounted depth, with `act` rendered from the accounting.
 *
 * Both exchanges refuse before any side effect, then settle the same way
 * ({@link settle}): the token is built with a fixed `jti`, its accounting is
 * recorded, the derivation is counted once (the commit point), and the token is
 * saved under the grant recorded for the presented token, marked so the
 * save-time gate re-checks the Mission's state without counting again. The
 * delegated token therefore lives and dies with that grant or family.
 */

import { canonicalize, carriedUnder, delegatedRoutingRefusal, entryOverlapsResource, type JsonValue } from "@mission/core";
import type { KoaContextWithOIDC } from "oidc-provider";
import type Provider from "oidc-provider";
import { audienceReferences, derivedAudiences } from "../kernel/approved-audience.js";
import type { DelegateCandidate } from "../kernel/delegate-matcher.js";
import { projectThroughEffectiveWithOrigin, SourceUnavailableError } from "../kernel/derive.js";
import { GateError, MissionStateUnavailableError } from "../kernel/kernel.js";
import type { AccountedActor, RecordedIssuance } from "../kernel/token-issuance-store.js";
import { standingPaymentRootOf } from "../kernel/standing-payment.js";
import type { AuthorityEntry, MissionRecord } from "../kernel/types.js";
import { audienceCollision, resourceAudiences, separationDeclared } from "./audience-separation.js";
import {
  ACCESS_TOKEN_TOKEN_TYPE,
  authoritySource,
  presentedTokenAuthority,
  TOKEN_EXCHANGE_GRANT_TYPE,
  txError,
  verifyAccessTokenSubject,
  verifySubjectPossession,
  verifyTokenEndpointDpop,
} from "./continuation-grant.js";
import { refuseTokenEndpointProof } from "./dpop-replay.js";
import {
  audienceCarriedEntries,
  gateErrorToMissionError,
  isGrantLive,
  KNOWN_DEPENDENCY_FAILURES,
  lifecycleMissionError,
  lifetimeRefusal,
  markDelegationHandle,
  markDelegationMint,
  MissionExchangeError,
  newResourceServer,
  noteCountedDerivation,
  resourceServerInfoFor,
  SCOPE_DECIDED_AT_SAVE,
  sourceUnavailableError,
  tokenEndpointGateRefusal,
  unreadableLifecycle,
  type AdapterOptions,
} from "./provider.js";

/** The reference AS's designation lifetime cap (D449), within the presented token and the Mission. */
export const DESIGNATION_MAX_LIFETIME_S = 300;

/**
 * @spec mission#designation, mission-base#exchange-types (#2095, D1386): the
 * designation's token type. As `requested_token_type` it selects designation;
 * as `subject_token_type` it selects the delegated exchange; it is the
 * designation response's `issued_token_type`.
 */
export const DESIGNATION_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:mission-designation";

/**
 * A structural cap on the rendered `act` chain, separate from any entry's
 * `max_depth` (which governs authority): a chain longer than this is refused
 * `invalid_request` before narrowing.
 */
export const MAX_DELEGATION_CHAIN = 8;

/**
 * The parameters that select Expansion on an access-token exchange: an
 * Expansion request carries `mission_intent` and `creation_request_id`, its
 * poll carries `deferral_code`, and `predecessor` is its cross-check. A
 * request carrying none of them is a delegated exchange where delegation is on.
 */
export const EXPANSION_SELECTORS = ["mission_intent", "creation_request_id", "deferral_code", "predecessor"] as const;

/**
 * @spec mission#designation: parameters a designation request never carries:
 * Expansion's selectors and inputs, an actor, and `resource` (a designation's
 * target is the client its `audience` names). A designation request carrying
 * one is refused, never routed.
 */
export const DESIGNATION_CONFLICTS = [...EXPANSION_SELECTORS, "actor_token", "resource"] as const;

/** Render an accounted chain (oldest delegate first) as a nested `act`, newest outermost. */
export function renderAct(chain: readonly AccountedActor[]): Record<string, unknown> | undefined {
  let act: Record<string, unknown> | undefined;
  for (const actor of chain) act = { ...actor, ...(act ? { act } : {}) };
  return act;
}

/** Whether the token's `act` is exactly the rendering of the accounted chain (both absent at depth 0). */
function actMatchesChain(act: unknown, chain: readonly AccountedActor[]): boolean {
  const rendered = renderAct(chain);
  if (rendered === undefined) return act === undefined;
  if (act === null || typeof act !== "object") return false;
  return canonicalize(act as JsonValue) === canonicalize(rendered as JsonValue);
}

/**
 * Fix the token's `jti` before it is recorded, counted and saved. oidc-provider
 * resolves a token's format when it generates the identifier (formats/dynamic.js
 * 9.10.0), so the identifier is generated here, after the resource server is
 * set, rather than passed in.
 */
function fixTokenId(at: { jti?: string }): void {
  at.jti = (at as unknown as { generateTokenId(): string }).generateTokenId();
}

/** The current time in epoch seconds, as oidc-provider stamps `iat`. */
const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/** An ISO instant in epoch seconds, rounded down so a bound never moves later. */
const epochOf = (iso: string): number => Math.floor(Date.parse(iso) / 1000);

/** An instant, in epoch milliseconds, that leaves under one whole second from now. */
export const underOneSecondLeft = (instantMs: number): boolean => instantMs - Date.now() < 1000;

/**
 * @spec mission#mission-bound-tokens, mission#issuance-gating (#2095, D1384
 * G): a Mission whose `expires_at` leaves under one whole second has no
 * lifetime left to issue under. While it is still active that is a condition
 * of the request, refused with neither Mission member, as the save-time clamp
 * refuses it; from `expires_at` on it is the Mission's expiry, with
 * `mission_error` `expired`. The pinned expiry below is in whole seconds, so
 * it cannot see this boundary itself.
 */
export function missionLifetimeExhausted(active: MissionRecord): Error | undefined {
  const expiresAtMs = Date.parse(active.expires_at);
  if (!underOneSecondLeft(expiresAtMs)) return undefined;
  return Date.now() >= expiresAtMs ? new MissionExchangeError("the Mission has expired", "expired") : lifetimeRefusal(true);
}

/**
 * Pin a token's absolute expiry (#1279 review). The bound is computed after
 * every awaited check, from absolute instants, and set on the token itself,
 * so time spent in the request can never carry it past its source; a bound
 * already reached refuses before settlement. Returns the seconds remaining,
 * or undefined after setting the refusal.
 */
export function pinExpiry(
  ctx: KoaContextWithOIDC,
  at: { exp?: number | undefined },
  bounds: readonly number[],
  exhausted: string,
): number | undefined {
  const now = nowSeconds();
  const exp = Math.min(...bounds);
  if (exp <= now) {
    txError(ctx, 400, "invalid_request", exhausted);
    return undefined;
  }
  at.exp = exp;
  return exp - now;
}

/**
 * The Mission's current lifecycle, its expiry applied. @spec
 * mission-base#gating (#2095, D1378 ruling 5): a stored lifecycle the AS
 * cannot read, or a state read that cannot complete, establishes no state, so
 * it throws 503 `temporarily_unavailable` with neither Mission member, never
 * an ending.
 */
export function readableLifecycle(kernel: AdapterOptions["kernel"], record: MissionRecord): MissionRecord {
  let observed: MissionRecord;
  try {
    observed = kernel.applyExpiry(record);
  } catch (e) {
    if (e instanceof MissionStateUnavailableError) throw sourceUnavailableError(e.message);
    throw e;
  }
  if (unreadableLifecycle(observed)) throw sourceUnavailableError("the Mission's stored lifecycle could not be read");
  return observed;
}

/**
 * The Mission's current state, refusing a Mission that is not active (D369:
 * `invalid_request` on Token Exchange), and state the AS cannot read 503
 * ({@link readableLifecycle}).
 */
export function activeMission(opts: AdapterOptions, record: MissionRecord): MissionRecord {
  const active = readableLifecycle(opts.kernel, record);
  if (active.state !== "active") {
    throw new MissionExchangeError(`mission ${record.id} is ${active.state}`, lifecycleMissionError(active));
  }
  return active;
}

/**
 * @spec runtime#input-authority-dependency, mission-base#gating (#2095, D1378
 * ruling 5): whether a dependency refusal names a failure known to the AS
 * (a withdrawal, an observed invalidation such as a disabled Subject), as
 * opposed to state it cannot establish.
 */
export function knownDependencyFailure(e: GateError): boolean {
  return e.failure !== undefined && KNOWN_DEPENDENCY_FAILURES.has(e.failure);
}

/**
 * @spec mission-base#gating, runtime#input-authority-dependency (#2095, D1378
 * ruling 5): a gate refusal at a Token Exchange this AS serves. State the AS
 * cannot establish (an unreadable stored lifecycle, a state read that cannot
 * complete, a dependency it cannot establish) is 503 `temporarily_unavailable`
 * with neither Mission member. A dependency known to have failed makes the
 * subject token unacceptable for the exchange: `invalid_request` (RFC 8693
 * Section 2.2.2) with neither member. Every other refusal is the exchange's
 * gate refusal ({@link tokenEndpointGateRefusal}). Anything else is returned
 * unchanged.
 */
export function exchangeGateRefusal(opts: AdapterOptions, e: unknown, missionId: string): unknown {
  if (e instanceof MissionStateUnavailableError) return sourceUnavailableError(e.message);
  if (!(e instanceof GateError)) return e;
  const observed = opts.kernel.observedRecord(missionId);
  if (unreadableLifecycle(observed)) return sourceUnavailableError("the Mission's stored lifecycle could not be read");
  if (e.reason === "authority_dependency") {
    return knownDependencyFailure(e) ? new MissionExchangeError(e.message) : sourceUnavailableError(e.message);
  }
  return tokenEndpointGateRefusal(e.reason, e.message, gateErrorToMissionError(e.reason, observed), true);
}

/**
 * The common settlement for a designation or a delegated token: record the
 * accounting under the token's fixed `jti`, count the derivation once (the
 * commit point), then save. A failed record refuses with nothing counted; a
 * refused count or save removes the record. A save refused after the count
 * fails the request, which returns the count (#935, D772).
 */
async function settle(
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
  at: InstanceType<Provider["AccessToken"]>,
  accounting: Parameters<NonNullable<AdapterOptions["tokenIssuanceStore"]>["recordDelegation"]>[0],
): Promise<string | undefined> {
  const store = opts.tokenIssuanceStore;
  if (!store) {
    txError(ctx, 500, "server_error", "delegation accounting is unavailable");
    return undefined;
  }
  try {
    store.recordDelegation(accounting);
  } catch {
    txError(ctx, 500, "server_error", "the delegation accounting could not be recorded");
    return undefined;
  }
  try {
    opts.kernel.gateDerivation(accounting.missionId);
    noteCountedDerivation(ctx, accounting.missionId);
  } catch (e) {
    store.remove(accounting.iss, accounting.jti);
    throw exchangeGateRefusal(opts, e, accounting.missionId);
  }
  ctx.oidc.entity("AccessToken", at);
  try {
    return await at.save();
  } catch (e) {
    store.remove(accounting.iss, accounting.jti);
    throw e;
  }
}

/** The presented token's recorded accounting, or undefined where its depth cannot be established. */
function accountingFor(opts: AdapterOptions, claims: Record<string, unknown>, missionId: string): RecordedIssuance | undefined {
  const jti = claims.jti;
  if (typeof jti !== "string") return undefined;
  const issuance = opts.tokenIssuanceStore?.resolve(opts.issuer, jti);
  if (!issuance || issuance.depth === undefined || issuance.chain === undefined) return undefined;
  if (issuance.missionId !== missionId) return undefined;
  return issuance;
}

/**
 * The Mission's effective authority, each entry with the approved Mission
 * Record entry it was computed from, or a 503 refusal on a source outage.
 * @spec resource-access#delegate-eligibility (#1275): only the local kernel
 * knows the approved entries and the provenance retained with them; an
 * injected source supplies entries without that origin, so every entry it
 * supplies resolves nothing at the delegation gate and narrows out.
 */
function effectiveWithOrigin(
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
  record: MissionRecord,
): Array<{ entry: AuthorityEntry; origin: AuthorityEntry }> | undefined {
  try {
    const source = authoritySource(opts);
    if (source === opts.kernel) return opts.kernel.effectiveEntriesWithOrigin(record);
    return source.effectiveAuthoritySet(record).map((entry) => ({ entry, origin: entry }));
  } catch (e) {
    if (e instanceof SourceUnavailableError) {
      txError(ctx, 503, "temporarily_unavailable", e.message);
      return undefined;
    }
    throw e;
  }
}

/**
 * @spec mission#delegation-constraints, resource-access#delegate-eligibility
 * (#1275, D457): the presented authority within the Mission's current
 * effective authority, narrowed to the entries `delegate` may carry at
 * accounted depth `depth`. Each projected entry resolves to the approved
 * entries it derives from and the provenance retained with them; where an
 * entry's eligibility defers to the delegation-authorization policy, the
 * policy is asked now, for this delegate and depth, and every retained list
 * must permit as well. An unresolved or ambiguous origin narrows the entry out.
 */
function delegableAuthority(
  opts: AdapterOptions,
  record: MissionRecord,
  presented: readonly AuthorityEntry[],
  effective: ReadonlyArray<{ entry: AuthorityEntry; origin: AuthorityEntry }>,
  delegate: DelegateCandidate,
  depth: number,
): AuthorityEntry[] {
  // @spec mission#transformation-capabilities, resource-access#qualified-narrowing
  // (#1717, #1377, D1025): an entry the projection modified is carried only
  // where the declared `narrowing` permits it; otherwise the delegated token
  // carries an entry only when it is equal to one the presented token carries.
  return carriedUnder(
    opts.kernel.narrowingDeclaration(),
    opts.kernel.delegableEntries(record, projectThroughEffectiveWithOrigin(presented, effective), delegate, depth),
    presented,
  );
}

/**
 * @spec mission#designation: the holder of a Mission-bound access token names
 * another client as `audience`. The router sends an access-token exchange here
 * only where delegation is on and `audience` names a client other than the
 * requester; the conflicting parameters were refused before routing.
 */
export async function handleDesignationExchange(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const params = ctx.oidc.params as Record<string, unknown>;
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;

  // 1. Parse.
  const designee = params.audience;
  if (typeof designee !== "string" || !designee) {
    txError(ctx, 400, "invalid_target", "a designation names exactly one client as audience");
    return;
  }
  // @spec mission#designation (#2095, D1386): a designation names another
  // client; the type selected it, so an audience naming the requester itself
  // is refused rather than read as a narrowing target.
  if (designee === client.clientId) {
    txError(ctx, 400, "invalid_target", "a designation names a client other than the requesting client");
    return;
  }
  if (params.scope !== undefined) {
    txError(ctx, 400, "invalid_scope", "a designation carries authority, not scope");
    return;
  }
  if (params.authorization_details !== undefined) {
    txError(ctx, 400, "invalid_request", "a designation carries the presented authority; the delegated exchange narrows it");
    return;
  }
  if (!(await provider.Client.find(designee))) {
    txError(ctx, 400, "invalid_target", "a designation's audience must name a registered client");
    return;
  }
  // Audience separation (#1274 review): the deployment must list the client,
  // its statement that no resource server accepts the identifier, and the
  // identifier must be none of the audiences the AS knows are accepted.
  if (!separationDeclared(designee, opts.designableClients)) {
    txError(ctx, 400, "invalid_target", "audience separation is not established for the designated client");
    return;
  }
  if (audienceCollision(designee, resourceAudiences(opts))) {
    txError(ctx, 400, "invalid_target", "the designated client's identifier is an audience a resource server accepts for this AS's tokens");
    return;
  }

  // 2. Possession of the presented token's own key. The token's own expiry
  // waits for the gate (@spec mission-base#exchange).
  const subject = await verifySubjectPossession(opts, ctx, { subjectError: "invalid_request", deferExpiry: true });
  if (!subject) return;
  const { record, jkt, claims } = subject;
  // @spec mission-template#prohibited-classes (#813, D830 ruling 3): a
  // standing-payment lineage is not delegated until its budget accounting
  // extends to a delegate.
  if (standingPaymentRootOf(opts.kernel, record)) {
    txError(ctx, 400, "invalid_target", "a standing-payment lineage is not delegated (#813)");
    return;
  }

  // 3. The holder: the token's client, and its accounted current actor.
  if (claims.client_id !== client.clientId) {
    txError(ctx, 400, "invalid_request", "subject_token was not issued to the requesting client");
    return;
  }
  const issuance = accountingFor(opts, claims, record.id);
  if (!issuance?.chain || issuance.depth === undefined || !actMatchesChain(claims.act, issuance.chain)) {
    txError(ctx, 400, "invalid_target", "the presented token's delegation depth cannot be established");
    return;
  }
  const holder =
    issuance.depth === 0
      ? record.client_id === client.clientId
      : issuance.chain[issuance.chain.length - 1]?.sub === client.clientId;
  if (!holder) {
    txError(ctx, 400, "invalid_request", "only the presented token's current actor may designate");
    return;
  }

  // 4. Lifecycle: an active Mission with a whole second left to issue under.
  const active = activeMission(opts, record);
  const exhausted = missionLifetimeExhausted(active);
  if (exhausted) throw exhausted;

  // 5. The presented token itself, after the gate, so an ended Mission takes
  // precedence over its expiry or revocation (@spec mission-base#exchange,
  // #2095): unexpired, and its source grant or family still live.
  if (typeof claims.exp !== "number" || claims.exp <= nowSeconds()) {
    txError(ctx, 400, "invalid_request", "subject_token has expired");
    return;
  }
  if (!(await isGrantLive(opts, provider, issuance.grantId))) {
    txError(ctx, 400, "invalid_request", "the presented token's grant is no longer valid");
    return;
  }

  // 6. Authority: the presented authority within the Mission's current
  // effective authority, keeping only the entries whose delegation policy
  // admits the designated client at the next depth. A `delegation` member
  // holding only other policy (such as `children`) delegates nothing here.
  const presented = presentedTokenAuthority(claims);
  if (!presented) {
    txError(ctx, 400, "invalid_request", "subject_token carries no readable authorization_details");
    return;
  }
  const withOrigin = effectiveWithOrigin(opts, ctx, active);
  if (!withOrigin) return;
  const effective = withOrigin.map((e) => e.entry);
  // The designated client is the delegate, at the next accounted depth: the
  // policy is asked here, and again at the redemption.
  const delegable = delegableAuthority(
    opts,
    active,
    presented,
    withOrigin,
    { sub: designee, assertedProfile: opts.kernel.actorProfile(designee) },
    issuance.depth + 1,
  );
  if (delegable.length === 0) {
    txError(ctx, 400, "invalid_target", "the presented authority carries no entry the designated client may be delegated");
    return;
  }
  // @spec mission#token-response, mission#transformation-capabilities (#1717,
  // D859): an entry without an original approved audience is not carried,
  // whether the Mission retains none for it or its association cannot be
  // established (D733 ruling 4); no redemption could issue it. A designation
  // left with no entry is refused here, before anything is counted.
  const references = audienceReferences(active.authority_set, active.approved_audiences);
  const authority = delegable.filter((entry) => derivedAudiences(entry, references).length > 0);
  if (authority.length === 0) {
    txError(ctx, 400, "invalid_target", "no entry the designation would carry has an original approved audience");
    return;
  }
  // Audience separation, against the Mission's own resources.
  const missionResources = [...effective, ...presented].map((e) => e.resource).filter((r): r is string => typeof r === "string");
  if (missionResources.includes(designee)) {
    txError(ctx, 400, "invalid_target", "the designated client's identifier is one of the Mission's resources");
    return;
  }

  // 7. Settle and return the designation, its expiry pinned within 300 s,
  // the presented token and the Mission.
  if (typeof claims.exp !== "number") {
    txError(ctx, 400, "invalid_request", "subject_token carries no exp");
    return;
  }
  // A presented token with under one whole second left bounds nothing it
  // could designate (@spec mission#mission-bound-tokens, #2095).
  if (underOneSecondLeft(claims.exp * 1000)) {
    txError(ctx, 400, "invalid_request", "the presented token has no lifetime left to designate");
    return;
  }
  const at = new provider.AccessToken({
    accountId: active.subject.sub,
    client,
    grantId: issuance.grantId,
    gty: TOKEN_EXCHANGE_GRANT_TYPE,
    rar: authority,
    scope: SCOPE_DECIDED_AT_SAVE,
  });
  const lifetime = pinExpiry(
    ctx,
    at,
    [nowSeconds() + DESIGNATION_MAX_LIFETIME_S, claims.exp, epochOf(active.expires_at)],
    "the presented token has no lifetime left to designate",
  );
  if (lifetime === undefined) return;
  at.resourceServer = newResourceServer(provider, designee, resourceServerInfoFor(designee, lifetime));
  fixTokenId(at);
  // A client audience: scope projection omits `scope`, as for a handle.
  markDelegationHandle(at);
  markDelegationMint(at, { may_act: { sub: designee, iss: opts.issuer } });
  const jwt = await settle(opts, ctx, at, {
    iss: opts.issuer,
    jti: at.jti as string,
    grantId: issuance.grantId,
    authorizationDetails: authority,
    kind: "designation",
    missionId: active.id,
    depth: issuance.depth,
    chain: issuance.chain,
    designee,
    designatorJkt: jkt,
  });
  if (jwt === undefined) return;
  ctx.status = 200;
  ctx.body = {
    access_token: jwt,
    // @spec mission#designation (#2095, D1386): the designation's own type.
    issued_token_type: DESIGNATION_TOKEN_TYPE,
    // RFC 8693 Section 2.2.1: usable only at this AS's delegated exchange, never as an access token.
    token_type: "N_A",
    expires_in: lifetime,
    // @spec mission#mission-response-parameters (#1719, D845): a designation
    // response SHOULD carry both members, taken up here; the committed record
    // values, verbatim.
    mission_id: active.id,
    mission_expires_at: active.expires_at,
    authorization_details: authority,
  };
  ctx.set("cache-control", "no-store");
}

/**
 * @spec mission#delegation: the delegated exchange. The designated client
 * presents the designation, authenticates, and proves its own key. The router
 * sends an exchange here when its `subject_token_type` is the designation
 * token type and the request selects no other operation.
 */
export async function handleDelegatedExchange(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const { kernel } = opts;
  const params = ctx.oidc.params as Record<string, unknown>;
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;

  // 0. @spec mission#delegated-exchange (#1718, D845): the delegate is a
  // client the AS authenticates by a method it relies on to identify the
  // client. The token endpoint has authenticated the request by the client's
  // registered method, so every method but `none` qualifies; a public client
  // (`none`) offers only its claimed client_id and is not a delegate. Refused
  // before anything is read or counted, with the status the endpoint's own
  // client-authentication refusals use.
  if (client.clientAuthMethod === undefined || client.clientAuthMethod === "none") {
    txError(ctx, 401, "invalid_client", "a delegated exchange requires client authentication; a public client is not a delegate");
    return;
  }

  // 1. Parse. @spec mission#delegated-exchange (#2095, D1386): the designation
  // is presented under its own type, for an access token.
  if (params.subject_token_type !== DESIGNATION_TOKEN_TYPE) {
    txError(ctx, 400, "invalid_request", "subject_token_type MUST be the designation token type");
    return;
  }
  if (params.requested_token_type !== undefined && params.requested_token_type !== ACCESS_TOKEN_TOKEN_TYPE) {
    txError(ctx, 400, "invalid_request", "a delegated exchange issues an access token");
    return;
  }
  if (typeof params.subject_token !== "string" || !params.subject_token) {
    txError(ctx, 400, "invalid_request", "subject_token (a designation) required");
    return;
  }
  if (params.actor_token !== undefined || params.actor_token_type !== undefined) {
    txError(ctx, 400, "invalid_request", "this delegated exchange identifies the delegate by its client authentication; actor_token is not supported");
    return;
  }
  if (params.scope !== undefined) {
    txError(ctx, 400, "invalid_scope", "a delegated token carries authority, not scope");
    return;
  }
  if (params.authorization_details !== undefined) {
    txError(ctx, 400, "invalid_request", "a delegated token's authority is the designation's, narrowed for the delegate");
    return;
  }
  const resource = params.resource;
  if (typeof resource !== "string" || !resource) {
    txError(ctx, 400, "invalid_request", "resource (the delegated token's target) required: a designation's audience is a client");
    return;
  }
  // @spec mission-base#exchange: `audience` and `resource` name one target.
  if (params.audience !== undefined && params.audience !== resource) {
    txError(ctx, 400, "invalid_target", "resource and audience name different targets");
    return;
  }

  // 2. The designation, by its own verifier: never a possession check, since
  // a designation carries no key and its holder is the requesting client. A
  // designation is a Mission access token of this AS (#831). Its own expiry
  // waits for the gate (@spec mission-base#exchange).
  const designationToken = await verifyAccessTokenSubject(opts, params.subject_token, { deferExpiry: true });
  if (!designationToken.ok) {
    txError(ctx, 400, "invalid_request", designationToken.description);
    return;
  }
  const claims = designationToken.claims;
  const missionId = (claims.mission as { id?: unknown } | undefined)?.id;
  const issuance = typeof missionId === "string" ? accountingFor(opts, claims, missionId) : undefined;
  const mayAct = claims.may_act as { sub?: unknown } | undefined;
  if (
    typeof missionId !== "string" ||
    issuance?.kind !== "designation" ||
    issuance.designee !== client.clientId ||
    claims.aud !== client.clientId ||
    mayAct?.sub !== client.clientId
  ) {
    txError(ctx, 400, "invalid_request", "subject_token is not a designation naming the requesting client");
    return;
  }
  const record = kernel.get(missionId);
  if (!record || !issuance.chain || issuance.depth === undefined) {
    txError(ctx, 400, "invalid_request", "subject_token is not a designation naming the requesting client");
    return;
  }

  // 3. The delegate's own key.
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
  const { jkt } = verified.proof;
  if (jkt === issuance.designatorJkt) {
    txError(ctx, 400, "invalid_request", "a delegated token is bound to the delegate's own key, not the delegating party's");
    return;
  }

  // 4. Lifecycle, then the designation itself (unexpired, its source grant
  // still live), afresh at every redemption: an ended Mission takes
  // precedence over the designation's expiry or revocation (@spec
  // mission-base#exchange, #2095).
  const active = activeMission(opts, record);
  const exhausted = missionLifetimeExhausted(active);
  if (exhausted) throw exhausted;
  if (typeof claims.exp !== "number" || claims.exp <= nowSeconds()) {
    txError(ctx, 400, "invalid_request", "the designation has expired");
    return;
  }
  if (!(await isGrantLive(opts, provider, issuance.grantId))) {
    txError(ctx, 400, "invalid_request", "the designation's source grant is no longer valid");
    return;
  }

  // 5. Narrowing at the accounted depth, for this client as delegate.
  if (issuance.chain.length + 1 > MAX_DELEGATION_CHAIN) {
    txError(ctx, 400, "invalid_request", `a delegation chain longer than ${MAX_DELEGATION_CHAIN} is not supported`);
    return;
  }
  const depth = issuance.depth + 1;
  const profile = kernel.actorProfile(client.clientId);
  const actor: AccountedActor = { iss: opts.issuer, sub: client.clientId, ...(profile ? { sub_profile: profile } : {}) };
  const designated = presentedTokenAuthority(claims);
  if (!designated) {
    txError(ctx, 400, "invalid_request", "subject_token carries no readable authorization_details");
    return;
  }
  const withOrigin = effectiveWithOrigin(opts, ctx, active);
  if (!withOrigin) return;
  // Entries for `resource`: each whose resource tree overlaps it, through
  // the shared matcher, as at token emission (resource-access#resource-matching,
  // #1440). The designation's entries are evaluated afresh against the
  // approved entries, their retained provenance and the current policy: a
  // permit at the designation is never reused here.
  const authority = delegableAuthority(
    opts,
    active,
    designated,
    withOrigin,
    { sub: client.clientId, assertedProfile: profile },
    depth,
  ).filter((e) => entryOverlapsResource(e, resource));
  if (authority.length === 0) {
    txError(ctx, 400, "invalid_target", "no entry of the designation permits this delegate at this depth for this resource");
    return;
  }

  // 6. Routing: a delegated token reaches only a Mission-aware target (D166).
  const refusal = delegatedRoutingRefusal(opts.scopeProjection, [resource]);
  if (refusal) {
    txError(ctx, 400, "invalid_target", refusal);
    return;
  }

  // 7. Settle and return the delegated token. The designation is still
  // unexpired after every awaited check, and the token's expiry is pinned
  // within the access-token lifetime and the Mission.
  const chain = [...issuance.chain, actor];
  if (typeof claims.exp !== "number" || claims.exp <= nowSeconds()) {
    txError(ctx, 400, "invalid_request", "the designation has expired");
    return;
  }
  // @spec mission#token-response (#1503 finding 7, D733 ruling 1): only the
  // entries whose original approved audience includes the token's audience,
  // so the token, its response and its accounting carry the same set.
  const carried = audienceCarriedEntries(active, [resource], authority);
  const at = new provider.AccessToken({
    accountId: active.subject.sub,
    client,
    grantId: issuance.grantId,
    gty: TOKEN_EXCHANGE_GRANT_TYPE,
    rar: carried,
    scope: SCOPE_DECIDED_AT_SAVE,
  });
  // @spec mission#designation, mission-base#exchange (#2095, D1386, owner
  // review P0): the delegated token ends no later than its designation, whose
  // own expiry is no later than the credential it was derived from.
  const lifetime = pinExpiry(
    ctx,
    at,
    [nowSeconds() + (opts.accessTokenTTL ?? 300), claims.exp as number, epochOf(active.expires_at)],
    "the Mission has no lifetime left to delegate",
  );
  if (lifetime === undefined) return;
  at.resourceServer = newResourceServer(provider, resource, resourceServerInfoFor(resource, lifetime));
  at.jkt = jkt; // the delegate's own key
  fixTokenId(at);
  markDelegationMint(at, { act: renderAct(chain) });
  const jwt = await settle(opts, ctx, at, {
    iss: opts.issuer,
    jti: at.jti as string,
    grantId: issuance.grantId,
    authorizationDetails: carried,
    kind: "delegated",
    missionId: active.id,
    depth,
    chain,
  });
  if (jwt === undefined) return;
  ctx.status = 200;
  ctx.body = {
    access_token: jwt,
    issued_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    token_type: "DPoP",
    expires_in: lifetime,
    ...((at as { scope?: string }).scope ? { scope: (at as { scope?: string }).scope } : {}),
    // @spec mission#mission-response-parameters (#1719, D845): a delegated
    // exchange response MUST carry both members, since the delegate never
    // received the creating response; the committed record values, verbatim.
    mission_id: active.id,
    mission_expires_at: active.expires_at,
    authorization_details: carried,
  };
  ctx.set("cache-control", "no-store");
}
