/**
 * @spec mission-base#exchange, mission#self-exchange (#2095, D1378 ruling 1):
 * the narrowing exchange.
 *
 * The client of a Mission presents a Mission access token it holds and receives
 * one access token for the same Mission, no broader than the presented token,
 * for one target. It issues no refresh token: the Mission's grant lineage is
 * its only refresh path. Each success is one counted derivation.
 *
 * The checks run in the base's order, after the token endpoint's own (client
 * authentication, then the DPoP proof): (1) the subject token is a Mission
 * access token this AS issued, (2) the client is that token's client and the
 * token carries no actor context, (3) the client proves the token's key, then
 * the Mission record (rule 1: only its approved agent), (4) issuance gating
 * without counting, (5) the token itself is still valid, (6) the subset rule
 * and the audience. Steps 1 to 3 read no Mission state, so a party that cannot
 * show it holds the token learns nothing about the Mission.
 *
 * The token is saved under the grant the presented token was issued under, so
 * it lives and dies with that grant and its Mission.
 */
import {
  carriedUnder,
  isSubsetSetUnderIgnoringCapabilitySources,
  projectScope,
  registeredDefinitionViolation,
  splitScope,
} from "@mission/core";
import type { KoaContextWithOIDC } from "oidc-provider";
import type Provider from "oidc-provider";
import { audienceProjection, audienceReferences, intentAudienceRefusal } from "../kernel/approved-audience.js";
import {
  type DeploymentDefinedTypes,
  delegationLimitViolation,
  malformedMatcherInRequest,
  refusedMemberInRequest,
} from "../kernel/authorization-details-metadata.js";
import { issuedWhole, projectThroughEffectiveUnder, SourceUnavailableError } from "../kernel/derive.js";
import { roundedIntegersByEntry } from "../kernel/intent.js";
import type { AuthorityEntry, MissionRecord } from "../kernel/types.js";
import {
  ACCESS_TOKEN_TOKEN_TYPE,
  authoritySource,
  presentedTokenAuthority,
  REFRESH_TOKEN_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
  txError,
  type VerifiedTokenEndpointProof,
  verifyAccessTokenSubject,
  verifyTokenEndpointDpop,
} from "./continuation-grant.js";
import { exchangeGateRefusal, missionLifetimeExhausted, pinExpiry, underOneSecondLeft } from "./delegation-exchange.js";
import { refuseTokenEndpointProof } from "./dpop-replay.js";
import {
  isGrantLive,
  markDelegationMint,
  newResourceServer,
  noteCountedDerivation,
  resourceServerInfoFor,
  SCOPE_DECIDED_AT_SAVE,
  sourceUnavailableError,
  type AdapterOptions,
} from "./provider.js";

/** The current time in epoch seconds, as oidc-provider stamps `iat`. */
const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/** An ISO instant in epoch seconds, rounded down so a bound never moves later. */
const epochOf = (iso: string): number => Math.floor(Date.parse(iso) / 1000);

/** The parsed, state-free part of a narrowing request. */
interface NarrowingRequest {
  subjectToken: string;
  requested: AuthorityEntry[] | undefined;
  /**
   * Per requested entry, the numbers binary64 read as integers though the
   * client's text is not one, for the delegation limits' check at step 6.
   */
  roundedByEntry: ReadonlySet<string>[];
  /** The target the request names, if it names one. */
  named: string | undefined;
  /**
   * The request's own refusal of its targets or `authorization_details`,
   * which the subset rule answers at step 6, after steps 1 to 5.
   */
  deferred?: { error: string; description: string };
}

/**
 * Parse the request before any token or state is read: the token types, the
 * subject token, the absence of an actor, at most one target, and the shape of
 * the requested entries. Returns undefined after setting the refusal.
 */
/**
 * @spec mission-base#subset (Stage 3 W1a RC3, D1424): why a requested entry
 * of a type other than `mission_resource_access` is refused before the
 * subset rule, or undefined: a type `types` does not register, or its type's
 * definition, which reads the entry with how the client wrote its numbers
 * (`roundedIntegers`). A definition that throws, or answers anything but a
 * string or undefined, refuses too.
 */
function deploymentEntryRefusal(
  types: DeploymentDefinedTypes | undefined,
  entry: AuthorityEntry,
  roundedIntegers: ReadonlySet<string> | undefined,
): string | undefined {
  const type = (entry as { type?: unknown }).type;
  if (type === "mission_resource_access") return undefined;
  const definition = typeof type === "string" && types && Object.hasOwn(types, type) ? types[type] : undefined;
  if (definition === undefined) return `unsupported authorization details type: ${String(type)}`;
  const written = { roundedIntegers: roundedIntegers ?? new Set<string>() };
  const violation = registeredDefinitionViolation(entry, { validate: (e) => definition.validate(e, written) });
  if (violation !== undefined) return `authorization_details entry fails the definition of its type: ${violation}`;
  return undefined;
}

/**
 * @spec mission-base#exchange holder rules (Stage 3 W1a RC4, D1424): whether
 * the client authenticated at the token endpoint as a confidential client:
 * by a registered method that proves a secret or a key. A public client
 * (`none`), or one registered with a method this list does not name, is not.
 */
const CONFIDENTIAL_TOKEN_ENDPOINT_AUTH_METHODS: ReadonlySet<string> = new Set([
  "client_secret_basic",
  "client_secret_post",
  "client_secret_jwt",
  "private_key_jwt",
  "tls_client_auth",
  "self_signed_tls_client_auth",
]);

function isConfidentialClient(client: { clientAuthMethod?: unknown }): boolean {
  return typeof client.clientAuthMethod === "string" && CONFIDENTIAL_TOKEN_ENDPOINT_AUTH_METHODS.has(client.clientAuthMethod);
}

function parseNarrowingRequest(ctx: KoaContextWithOIDC): NarrowingRequest | undefined {
  const params = ctx.oidc.params as Record<string, unknown>;
  // @spec mission-base#exchange: a refresh token is never a subject token.
  if (params.subject_token_type === REFRESH_TOKEN_TOKEN_TYPE) {
    txError(ctx, 400, "invalid_request", "a refresh token MUST NOT be accepted as subject_token; present the Mission access token");
    return undefined;
  }
  if (params.subject_token_type !== ACCESS_TOKEN_TOKEN_TYPE) {
    txError(ctx, 400, "invalid_request", "subject_token_type MUST be the access_token token type");
    return undefined;
  }
  if (params.requested_token_type !== undefined && params.requested_token_type !== ACCESS_TOKEN_TOKEN_TYPE) {
    txError(ctx, 400, "invalid_request", "requested_token_type names a token type this exchange does not issue");
    return undefined;
  }
  const subjectToken = params.subject_token;
  if (typeof subjectToken !== "string" || !subjectToken) {
    txError(ctx, 400, "invalid_request", "subject_token (the Mission access token) required");
    return undefined;
  }
  // A no-actor exchange: a delegate narrows only through the delegated
  // exchange, so an actor is refused rather than silently dropped.
  if (params.actor_token !== undefined || params.actor_token_type !== undefined) {
    txError(ctx, 400, "invalid_request", "actor_token is not supported on this exchange");
    return undefined;
  }
  // @spec mission-base#exchange (Stage 3 W1a review): the request's own
  // targets and `authorization_details` are the subset rule's (step 6), so
  // their refusals are kept for that step and answer only after steps 1 to 5.
  const refuseAtStep6 = (error: string, description: string): NarrowingRequest => ({
    subjectToken,
    requested: undefined,
    roundedByEntry: [],
    named: undefined,
    deferred: { error, description },
  });
  const resource = params.resource;
  const audience = params.audience;
  if ((resource !== undefined && (typeof resource !== "string" || !resource)) || (audience !== undefined && (typeof audience !== "string" || !audience))) {
    return refuseAtStep6("invalid_target", "a narrowing exchange names at most one target");
  }
  if (resource !== undefined && audience !== undefined && resource !== audience) {
    return refuseAtStep6("invalid_target", "resource and audience name different targets");
  }
  let requested: AuthorityEntry[] | undefined;
  let roundedByEntry: ReadonlySet<string>[] = [];
  const requestedRaw = params.authorization_details;
  if (requestedRaw !== undefined) {
    let parsed: unknown = requestedRaw;
    if (typeof requestedRaw === "string") {
      try {
        parsed = JSON.parse(requestedRaw);
      } catch {
        return refuseAtStep6("invalid_request", "authorization_details must be a JSON array");
      }
      // @spec resource-access#entry-validation (#2096, D1404): the limits are
      // read from the client's text, so text the strict reader cannot read is
      // refused as text that does not parse.
      const rounded = roundedIntegersByEntry(requestedRaw);
      if (!rounded) return refuseAtStep6("invalid_request", "authorization_details must be a JSON array");
      roundedByEntry = rounded;
    }
    if (!Array.isArray(parsed)) return refuseAtStep6("invalid_request", "authorization_details must be a JSON array");
    requested = parsed as AuthorityEntry[];
  }
  return { subjectToken, requested, roundedByEntry, named: (resource ?? audience) as string | undefined };
}

export async function handleNarrowingExchange(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const { kernel } = opts;
  const params = ctx.oidc.params as Record<string, unknown>;
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;

  // The token endpoint's own check: a complete, fresh DPoP proof
  // (@spec RFC 9449 Section 4.3), before anything of the exchange.
  // @spec mission-base#exchange (Stage 3 W1a RC4, D1424): a request with no
  // `DPoP` header at all is admitted only where the configuration permits a
  // Bearer exchange and the client is not registered
  // `dpop_bound_access_tokens` (RFC 9449 Section 5.2); step 3 then admits it
  // only for a subject token that is not sender-constrained, from a
  // confidential client. A header that is present is verified, whatever its
  // value: an invalid proof is refused, never read as an absent one.
  const bearerPermitted = opts.bearerTokenExchange === true && client.dpopBoundAccessTokens !== true;
  let proved: VerifiedTokenEndpointProof | undefined;
  if (!(bearerPermitted && ctx.headers.dpop === undefined)) {
    const proofJws = ctx.get("DPoP");
    if (!proofJws) {
      txError(ctx, 400, "invalid_dpop_proof", "DPoP proof JWT required");
      return;
    }
    const proof = await verifyTokenEndpointDpop(opts, proofJws);
    if (!proof.ok) {
      refuseTokenEndpointProof(ctx, proof);
      return;
    }
    proved = proof.proof;
  }

  const request = parseNarrowingRequest(ctx);
  if (!request) return;

  // 1. A Mission access token this AS issued, by its signature, with a
  // readable authority. Its expiry is step 5's, so an ended Mission's refusal
  // (step 4) is not lost to the token's own expiry.
  const verified = await verifyAccessTokenSubject(opts, request.subjectToken, { deferExpiry: true });
  if (!verified.ok) {
    txError(ctx, 400, "invalid_request", verified.description);
    return;
  }
  const claims = verified.claims;
  const missionId = (claims.mission as { id?: unknown } | undefined)?.id;
  if (typeof missionId !== "string") {
    txError(ctx, 400, "invalid_request", "subject_token is missing the mission claim");
    return;
  }
  // @spec mission-base#subset (Stage 3 W1a RC1, D1424): an entry of a
  // deployment-defined type is read by its type's definition.
  const presented = presentedTokenAuthority(claims, kernel.deploymentTypes());
  if (!presented) {
    txError(ctx, 400, "invalid_request", "subject_token carries no readable authorization_details");
    return;
  }

  // 2. The client is the token's client, and the token names no other actor:
  // a delegate's token carries `act`, which this exchange never drops.
  if (claims.client_id !== client.clientId) {
    txError(ctx, 400, "invalid_request", "subject_token was not issued to the requesting client");
    return;
  }
  if (claims.act !== undefined) {
    txError(ctx, 400, "invalid_request", "subject_token actor context (act) is not supported on this exchange");
    return;
  }

  // 3. The client holds the token: the proof is under the token's own key.
  // This AS binds every Mission access token to a DPoP key; a token bound by
  // another mechanism names a key this exchange cannot verify.
  // @spec mission-base#exchange holder rules (Stage 3 W1a RC4, D1424): where
  // the configuration permits a Bearer exchange, a subject token that is not
  // sender-constrained is held by its client's authentication instead, so
  // only a confidential client exchanges it; the issued token is bound to the
  // request's proof where there is one, and is a Bearer token where there is
  // none.
  const cnf = claims.cnf;
  let jkt: string | undefined;
  if (cnf === undefined && opts.bearerTokenExchange === true) {
    if (!isConfidentialClient(client)) {
      txError(ctx, 400, "invalid_request", "a subject_token that is not sender-constrained is exchanged only by an authenticated confidential client");
      return;
    }
    jkt = proved?.jkt;
  } else {
    const cnfJkt = (cnf as { jkt?: unknown } | undefined)?.jkt;
    if (typeof cnfJkt !== "string" || !cnfJkt) {
      const constrained = cnf !== null && typeof cnf === "object" && Object.keys(cnf).length > 0;
      txError(
        ctx,
        400,
        "invalid_request",
        constrained ? "subject_token's sender constraint is not a DPoP key this exchange can verify" : "subject_token is not sender-constrained (no cnf)",
      );
      return;
    }
    if (proved === undefined) {
      txError(ctx, 400, "invalid_request", "subject_token is DPoP-bound; the request carries no DPoP proof of its key");
      return;
    }
    if (proved.jkt !== cnfJkt) {
      txError(ctx, 400, "invalid_request", "possession proof does not match the subject_token confirmation key");
      return;
    }
    jkt = proved.jkt;
  }
  // Only now the record. @spec mission#self-exchange rule 1: a no-actor
  // exchange is open only to the Mission's approved agent.
  const record = kernel.get(missionId);
  if (!record) {
    txError(ctx, 400, "invalid_request", "subject_token mission not found");
    return;
  }
  if (record.client_id !== client.clientId) {
    txError(ctx, 400, "invalid_request", "a no-actor exchange is open only to the Mission's approved agent");
    return;
  }

  // 4. Issuance gating, without counting: ending answers `mission_error`, a
  // registered non-ending state or the cap `mission_refusal`, a known
  // dependency failure `invalid_grant`, and state the AS cannot establish,
  // an unreadable stored lifecycle included, 503 (@spec mission-base#gating,
  // runtime#input-authority-dependency, D1378 ruling 5).
  let active: MissionRecord;
  try {
    kernel.applyExpiry(record);
    active = kernel.checkDerivation(record.id);
  } catch (e) {
    throw exchangeGateRefusal(opts, e, record.id);
  }
  const exhausted = missionLifetimeExhausted(active);
  if (exhausted) throw exhausted;

  // 5. The subject token itself: unexpired, and its issuance recorded for this
  // Mission under a grant that is still live.
  if (typeof claims.exp !== "number" || underOneSecondLeft(claims.exp * 1000)) {
    txError(ctx, 400, "invalid_request", "subject_token has expired");
    return;
  }
  const jti = claims.jti;
  const issuance = typeof jti === "string" ? opts.tokenIssuanceStore?.resolve(opts.issuer, jti) : undefined;
  if (!issuance || issuance.missionId !== record.id) {
    txError(ctx, 400, "invalid_request", "the subject_token's issuance is not recorded for its Mission");
    return;
  }
  if (!(await isGrantLive(opts, provider, issuance.grantId))) {
    txError(ctx, 400, "invalid_request", "the presented token's grant is no longer valid");
    return;
  }

  // 6. The subset rule: the bound is the presented token's authority within
  // the Mission's current effective set; a requested set is issued whole or
  // refused; the token carries only the entries approved for its audience.
  if (request.deferred) {
    txError(ctx, 400, request.deferred.error, request.deferred.description);
    return;
  }
  // The target the request names, else the presented token's own single audience.
  const target = request.named ?? (typeof claims.aud === "string" ? claims.aud : undefined);
  // @spec intent#ceiling (Audiences): the Intent's audience bound opens this
  // step, before the subset rule's own conditions, so a request outside both
  // is refused invalid_target.
  const outsideIntent = target === undefined ? undefined : intentAudienceRefusal(active, [target]);
  if (outsideIntent !== undefined) {
    txError(ctx, 400, "invalid_target", outsideIntent);
    return;
  }
  // @spec resource-access#entry-validation (#1278, D457), resource-access#matching-allowed-delegates
  // (#1373): the projection rebuilds each requested entry without
  // `locations` and each delegate matcher from `sub` and `sub_profile`, so an
  // entry carrying either, or another member this type refuses, is refused
  // before the subset rule reads it. @spec mission-base#exchange (#2096,
  // D1405): part of the subset rule's step, so an ended Mission, and the
  // subject token's own validity, answer first.
  const refusedMember = refusedMemberInRequest(request.requested ?? []);
  if (refusedMember) {
    txError(ctx, 400, "invalid_authorization_details", refusedMember);
    return;
  }
  const malformedMatcher = malformedMatcherInRequest(request.requested ?? []);
  if (malformedMatcher) {
    txError(ctx, 400, "invalid_authorization_details", malformedMatcher);
    return;
  }
  // @spec resource-access#entry-validation, child-delegation#fanout (#2096,
  // D1404): a requested delegation limit is the client's, read as at
  // creation: `max_depth` a non-negative integer, `children.max_children` and
  // `max_child_depth` positive integers, each a safe integer written as an
  // integer. Part of the subset rule's step, so an ended Mission answers first.
  for (const [i, entry] of (request.requested ?? []).entries()) {
    const refused = delegationLimitViolation(entry, request.roundedByEntry[i]);
    if (refused) {
      txError(ctx, 400, "invalid_authorization_details", refused);
      return;
    }
  }
  // @spec mission-base#subset (Stage 3 W1a RC3, D1424): a requested entry of
  // a deployment-defined type meets its type's definition, as written, before
  // the subset rule compares it; an entry of a type this server does not
  // support is refused here too, never left to the comparison.
  for (const [i, entry] of (request.requested ?? []).entries()) {
    const refused = deploymentEntryRefusal(kernel.deploymentTypes(), entry, request.roundedByEntry[i]);
    if (refused) {
      txError(ctx, 400, "invalid_authorization_details", refused);
      return;
    }
  }
  let effective: AuthorityEntry[];
  try {
    effective = authoritySource(opts).effectiveAuthoritySet(active);
  } catch (e) {
    if (e instanceof SourceUnavailableError) throw sourceUnavailableError(e.message);
    throw e;
  }
  // @spec resource-access#qualified-narrowing (#1377, D1025): only the
  // effective entries issuance may carry; a modified entry is carried only
  // where the declared `narrowing` permits it, and an unchanged one as it stands.
  const narrowing = kernel.narrowingDeclaration();
  effective = carriedUnder(narrowing, effective, active.authority_set);
  let confined: AuthorityEntry[];
  if (request.requested === undefined) {
    // @spec mission-base#subset: absent a request, the entries of the bound,
    // as the Mission's current effective set narrows them.
    confined = projectThroughEffectiveUnder(narrowing, presented, effective);
    if (confined.length === 0) {
      txError(ctx, 400, "invalid_grant", "the presented authority is no longer within the Mission's effective authority");
      return;
    }
  } else {
    if (!isSubsetSetUnderIgnoringCapabilitySources(narrowing, request.requested, presented)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details exceed the presented token's authority");
      return;
    }
    if (!isSubsetSetUnderIgnoringCapabilitySources(narrowing, request.requested, effective)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details exceed the Mission authority");
      return;
    }
    // @spec mission#subset, mission#error-mapping (#1513; #1508, D625): every
    // requested entry is issued whole, or the request is refused.
    if (!issuedWhole(request.requested, effective, kernel.deploymentTypes())) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details cannot be issued whole");
      return;
    }
    confined = projectThroughEffectiveUnder(narrowing, request.requested, effective);
    if (confined.length === 0) {
      txError(ctx, 400, "invalid_authorization_details", "confined authorization_details must be non-empty");
      return;
    }
  }
  if (target === undefined) {
    txError(ctx, 400, "invalid_target", "the request names no target and the subject_token has no single audience");
    return;
  }
  // @spec mission#token-response, mission#error-mapping (#1503 finding 7, D733 ruling 1).
  const forTarget = audienceProjection(
    audienceReferences(active.authority_set, active.approved_audiences),
    [target],
    confined,
    request.requested !== undefined,
    kernel.deploymentTypes(),
  );
  if (forTarget.refusal !== undefined) {
    txError(ctx, 400, "invalid_target", forTarget.refusal);
    return;
  }
  const issued = forTarget.issued;
  // @spec mission#scope-projection: refused here, before the count; save()
  // decides with the same function over the same inputs.
  const requestedScope = splitScope(params.scope);
  if (requestedScope.oidc.length) {
    txError(ctx, 400, "invalid_scope", `requested scope value ${requestedScope.oidc[0]} cannot be granted on this grant`);
    return;
  }
  const projection = projectScope({
    mapping: opts.scopeProjection,
    audiences: [target],
    entries: issued,
    projectionDeclared: (type) => kernel.projectionDeclared(type),
    ...(requestedScope.resource.length ? { requested: { values: requestedScope.resource, explicit: true } } : {}),
  });
  if (projection.outcome === "refuse") {
    txError(ctx, 400, projection.error, projection.reason);
    return;
  }

  // Mint: an expiry no later than the presented token's and the Mission's,
  // pinned after every awaited check.
  const lifetimeRefusal = missionLifetimeExhausted(active);
  if (lifetimeRefusal) throw lifetimeRefusal;
  if (underOneSecondLeft(claims.exp * 1000)) {
    txError(ctx, 400, "invalid_request", "subject_token has expired");
    return;
  }
  const now = nowSeconds();
  const at = new provider.AccessToken({
    accountId: active.subject.sub,
    client,
    grantId: issuance.grantId,
    gty: TOKEN_EXCHANGE_GRANT_TYPE,
    rar: issued,
    scope: SCOPE_DECIDED_AT_SAVE,
  });
  const lifetime = pinExpiry(
    ctx,
    at,
    [now + (opts.accessTokenTTL ?? 300), claims.exp, epochOf(active.expires_at)],
    "the presented token has no lifetime left to narrow",
  );
  if (lifetime === undefined) return;
  at.resourceServer = newResourceServer(provider, target, resourceServerInfoFor(target, lifetime));
  if (jkt !== undefined) at.jkt = jkt;
  // Counted once here; the save-time gate re-checks state without counting again.
  markDelegationMint(at, {});

  // One derivation. A failure after the count, before the token leaves,
  // returns it (#935, D772).
  try {
    kernel.gateDerivation(record.id);
    noteCountedDerivation(ctx, record.id);
  } catch (e) {
    throw exchangeGateRefusal(opts, e, record.id);
  }
  ctx.oidc.entity("AccessToken", at);
  const jwt = await at.save();

  ctx.status = 200;
  ctx.body = {
    access_token: jwt,
    issued_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    token_type: jkt === undefined ? "Bearer" : "DPoP",
    expires_in: lifetime,
    ...((at as { scope?: string }).scope ? { scope: (at as { scope?: string }).scope } : {}),
    // @spec mission#mission-response-parameters: the committed record values, verbatim.
    mission_id: active.id,
    mission_expires_at: active.expires_at,
    authorization_details: issued,
  };
  ctx.set("cache-control", "no-store");
}
