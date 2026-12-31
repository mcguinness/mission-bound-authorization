/**
 * @spec draft-mcguinness-oauth-mission-cross-domain (ID-JAG profile)
 *
 * Issue a Mission-bound cross-domain grant (ID-JAG): a JWT authorization
 * grant, signed by the Mission issuer, audienced to the target Resource AS,
 * <=300s, exp not exceeding the Mission's expires_at, sender-constrained by
 * cnf, one-time via jti, carrying the mission claim (id/issuer/expires_at
 * unchanged, never authority_hash) and the audience-scoped authorization_details. Gated as a
 * derivation (D26 lifecycle). Backs M9.
 */

import { randomBytes } from "node:crypto";
import type { ActObject } from "@mission/actor-chain";
import { SignJWT, type CryptoKey, type JWTPayload } from "jose";
import { isSubsetEntry, isSubsetSetUnderIgnoringCapabilitySources, narrowingPermits } from "@mission/core";
import type { DelegateCandidate } from "./delegate-matcher.js";
import { type OriginProjection, projectThroughEffective } from "./derive.js";
import { combineOrigins, type DelegationCandidate, retainedOrigins } from "./eligibility-provenance.js";
import type { MissionKernel } from "./kernel.js";
import { assertNotStandingPaymentLineage } from "./standing-payment.js";
import type { AuthorityEntry, MissionRecord } from "./types.js";

export const ID_JAG_TYP = "oauth-id-jag+jwt";
export const ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
export const MAX_GRANT_LIFETIME_S = 300;
/**
 * @spec derivation-limits#counted-operations (#935, D772): the settling
 * authority recorded when the issuing process itself observed a grant fail
 * before it left.
 */
export const IN_PROCESS_NON_ACCEPTANCE = "as:in-process-failure";

/**
 * @spec cross-domain#audience-scope: project only the authority-set entries
 * whose resource the target Resource AS is authoritative for.
 */
/**
 * @spec id-continuation-assertion — a requested authorization_details that the
 * audience-scoped authority no longer covers when the gate admits the grant
 * (ICA -02 5.5.6: invalid_authorization_details).
 */
export class RequestedAuthorityExceededError extends Error {}

/**
 * @spec mission#delegation-constraints, id-continuation-assertion — the
 * authority filter left no audience-scoped entry for the grant: delegation
 * constraints narrowed every entry out for the delegate ("Empty result":
 * invalid_target), or no entry of a requested resource survives.
 */
export class AuthorityNarrowedToEmptyError extends Error {}

/**
 * @spec cross-domain#pre-established-trust, #cross-domain-grant (#1166, D510)
 * — one entry of the originating AS's destination-scoped mapping: a
 * requesting client's registration at a target Resource AS (ID-JAG -04
 * Section 5). The two identifiers can be the same string.
 */
export interface DestinationClientRegistration {
  /** The target Resource AS's issuer identifier. */
  targetAs: string;
  /** The requesting client's identifier at this (the originating) AS. */
  clientId: string;
  /** That client's registration at the target Resource AS. */
  destinationClientId: string;
}

/**
 * @spec cross-domain#cross-domain-grant (#1166, D510); id-continuation-assertion
 * (ICA -02 5.5.5) — the destination-scoped mapping names no registration, or
 * more than one, for the requesting client at the target Resource AS. Refused
 * `invalid_target`; never answered with the client's identifier at this AS.
 */
export class DestinationClientUnresolvedError extends Error {
  constructor(
    readonly reason: "missing" | "ambiguous",
    message: string,
  ) {
    super(message);
  }
}

/**
 * @spec cross-domain#cross-domain-grant (#1166, D510; ID-JAG -04 Sections 3.1
 * and 5) — resolve the authenticated requesting client's registration at the
 * target Resource AS, the value the grant carries as `client_id`. Entries that
 * name the same registration count once; distinct registrations for one client
 * and target are ambiguous. There is no default: an absent mapping refuses.
 */
export function resolveDestinationClientId(
  registrations: readonly DestinationClientRegistration[] | undefined,
  requestingClientId: string,
  targetAs: string,
): string {
  const ids = [
    ...new Set(
      (registrations ?? [])
        .filter((r) => r.clientId === requestingClientId && r.targetAs === targetAs)
        .map((r) => r.destinationClientId),
    ),
  ];
  if (ids.length === 0) {
    throw new DestinationClientUnresolvedError(
      "missing",
      `no registration for client ${requestingClientId} at ${targetAs}`,
    );
  }
  if (ids.length > 1) {
    throw new DestinationClientUnresolvedError(
      "ambiguous",
      `more than one registration for client ${requestingClientId} at ${targetAs}`,
    );
  }
  return ids[0] as string;
}

export function audienceScopedAuthority(
  authoritySet: AuthorityEntry[],
  resourceToAs: (resource: string) => string,
  targetAs: string,
): AuthorityEntry[] {
  return authoritySet.filter((e) => resourceToAs(e.resource) === targetAs);
}

/**
 * @spec cross-domain#conveyed-delegation (#1374): whether the copy of
 * `candidate.entry` a cross-domain grant conveys keeps its `delegation`
 * member. The grant conveys no eligibility provenance, so a Resource AS would
 * decide onward delegation under its own policy where the Mission Issuer's
 * should govern. The member is kept only when the entry resolves to at least
 * one approved entry, every retained origin is `list` (combined with
 * {@link combineOrigins}, so a combination never selects the more permissive
 * origin and an unresolved one stays unresolved), the conveyed member carries
 * a committed `allowed_delegates` list, and the conveyed entry, its
 * `delegation` included, is no broader than each approved entry it resolves
 * to (so every inherited list restriction is preserved). An entry without
 * `delegation` has nothing to omit.
 */
export function conveysDelegation(candidate: DelegationCandidate): boolean {
  const { entry, approved } = candidate;
  if (entry.delegation === undefined) return true;
  if (approved.length === 0) return false;
  if (combineOrigins(...approved.map((a) => a.origin)) !== "list") return false;
  if (entry.delegation.allowed_delegates === undefined) return false;
  return approved.every((a) => isSubsetEntry(entry, a.entry));
}

/**
 * @spec cross-domain#conveyed-delegation (#1374): the copy of `carried` a
 * cross-domain grant conveys. Each carried entry resolves, by identity, to the
 * audience-scoped candidates it was taken from, and each candidate's approved
 * entries resolve to the provenance retained with `record` at its derivation
 * (as the delegation gate resolves them). An entry that keeps its `delegation`
 * ({@link conveysDelegation}) is conveyed as it is; any other entry carrying
 * `delegation` is conveyed as a copy without it, which also drops a nested
 * `children` grant. An entry no candidate resolves (one an `authorityFilter`
 * rebuilt) is unresolved and omits it.
 *
 * Only the conveyed copy changes: it runs after the delegation gate decided
 * the current grant's eligibility against the approved record, so it never
 * admits an entry the gate excluded, and the approved record and its
 * `authority_hash` are never written.
 */
export function conveyedCopy(
  record: MissionRecord,
  candidates: ReadonlyArray<OriginProjection<AuthorityEntry>>,
  carried: readonly AuthorityEntry[],
): AuthorityEntry[] {
  const origins = retainedOrigins(record.authority_set, record.eligibility_provenance);
  const keeps = new Map<AuthorityEntry, boolean>();
  for (const candidate of candidates) {
    const resolved: DelegationCandidate = {
      entry: candidate.entry,
      approved: candidate.origins.map((origin) => {
        const index = record.authority_set.indexOf(origin);
        return { entry: origin, origin: index < 0 ? null : (origins[index] ?? null) };
      }),
    };
    keeps.set(candidate.entry, (keeps.get(candidate.entry) ?? true) && conveysDelegation(resolved));
  }
  return carried.map((entry) => {
    if (entry.delegation === undefined || keeps.get(entry) === true) return entry;
    const { delegation: _omitted, ...conveyed } = entry;
    return conveyed;
  });
}

export interface IssueGrantInput {
  missionId: string;
  targetAs: string;
  /**
   * @spec cross-domain#cross-domain-grant (#1166, D510; ID-JAG -04 Section
   * 3.1): the requesting client's registration at the target Resource AS, as
   * {@link resolveDestinationClientId} resolves it. Emitted as the grant's
   * `client_id` claim, which the Resource AS checks against the client it
   * authenticates (ID-JAG -04 Section 4.4.1).
   */
  clientId: string;
  /** Presenting client's DPoP key thumbprint (sender-constraint, cnf.jkt). */
  cnfJkt: string;
  resourceToAs: (resource: string) => string;
  /**
   * @spec id-continuation-assertion: optional, opt-in continuation extensions.
   * When every field below is omitted the emitted ID-JAG is byte-identical to
   * the legacy grant (this is the same code path, not a sibling emitter).
   */
  /**
   * Audience-local subject. When present it REPLACES `record.subject.sub` as
   * the ID-JAG's `sub`. The deterministic resolver that computes it lives in
   * the caller (a later PR); here the value is consumed verbatim.
   */
  sub?: string;
  /**
   * Fresh new-hop continuation handle, minted by the caller. Emitted as the
   * top-level `identity_continuation_handle` claim; never generated here.
   */
  identityContinuationHandle?: string;
  /**
   * Pre-built, already-collapsed `act` lineage (the caller builds/collapses it
   * with `extendChainCollapsing`). Emitted verbatim as the `act` claim.
   */
  act?: ActObject;
  /**
   * Root auth envelope, carried not refreshed. Present sub-fields are emitted
   * as top-level `auth_time`/`acr`/`amr`; absent sub-fields are omitted.
   */
  authEnvelope?: { auth_time?: number; acr?: string; amr?: string[] };
  /**
   * @spec id-continuation-assertion — a requested authorization_details subset.
   * When present, the grant carries it projected through the audience-scoped
   * Effective Authority Set instead of that whole set (ICA -02 5.5.3 rule 7:
   * the issued ID-JAG carries the values "that express the granted
   * authority"); a request the set does not cover refuses issuance with
   * {@link RequestedAuthorityExceededError}.
   */
  requestedAuthority?: AuthorityEntry[];
  /**
   * @spec mission#delegation-constraints, id-continuation-assertion — the
   * narrowing a caller applies to the audience-scoped Effective Authority Set
   * once the derivation gate admits: for the continuation grant, the entries
   * this delegate may carry at its delegation depth, then those of the
   * requested resources. The grant carries only the result (and any
   * requestedAuthority must fit it); an empty result refuses with
   * {@link AuthorityNarrowedToEmptyError}.
   */
  authorityFilter?: (entries: AuthorityEntry[]) => AuthorityEntry[];
  /**
   * @spec mission#delegation-constraints, resource-access#delegate-eligibility
   * (#1275): the delegate this grant is issued to and the accounted delegation
   * depth of the grant. When present at a depth above 0, the audience-scoped
   * entries are first narrowed to those the delegate may carry
   * (MissionKernel.delegableEntries), evaluated against the Mission as the
   * derivation gate admits it, with the current delegation-authorization
   * policy: a decision taken before the gate is never reused. `authorityFilter`
   * then applies to the result.
   */
  delegation?: { delegate: DelegateCandidate; depth: number };
  /**
   * @spec id-continuation-assertion — runs once the derivation gate, the count
   * and the audience projection have admitted the grant, and before it is
   * signed. A throw aborts issuance: nothing is signed. The continuation
   * exchange reserves its assertion and records its child hop here, so a
   * refused request leaves neither.
   */
  beforeSign?: () => void;
  /**
   * @spec control-plane#serialization — OPTIONAL durable operation identity.
   * When supplied, the counted derivation is reserved against it and a repeat
   * of the same identity REPLAYS the recorded grant instead of counting a
   * second derivation. When omitted, the reservation is keyed by the grant's
   * own `jti`, so the operation is reconcilable but not replayable.
   */
  operationId?: string;
  /**
   * @spec mission-base#exchange (#2095, D1383): the `exp` (seconds) of the
   * subject token the grant is exchanged from. The grant never outlasts it.
   */
  notAfter?: number;
}

/**
 * Issue the ID-JAG. Gated on Mission state as a derivation; refuses when the
 * Mission is not active (this is how the issuer's lifecycle gate reaches
 * across the boundary -- after revocation the next grant request is refused).
 */
export async function issueCrossDomainGrant(
  kernel: MissionKernel,
  signKey: CryptoKey,
  kid: string,
  input: IssueGrantInput,
): Promise<{ grant: string; jti: string; audienceScoped: AuthorityEntry[] }> {
  // @spec control-plane#serialization — the grant identity is minted BEFORE the
  // count, so the counted derivation and the grant it pays for share one
  // durable reservation, released on acceptance below, with ONE in-flight owner
  // per operation identity: signing is asynchronous, so two callers presenting
  // one identity would otherwise mint two grants against one counted derivation.
  // @spec mission-template#prohibited-classes (#813, D830 ruling 3): a
  // Mission in a standing-payment lineage is not continued across a domain
  // until that budget accounting extends there. Refused before any count.
  const mission = kernel.get(input.missionId);
  if (mission) assertNotStandingPaymentLineage(kernel, mission, "a cross-domain grant");
  const jti = `jag_${randomBytes(12).toString("base64url")}`;
  const operationId = input.operationId ?? jti;
  return kernel.exclusiveDerivation(input.missionId, operationId, () =>
    mintCrossDomainGrant(kernel, signKey, kid, input, jti, operationId),
  );
}

async function mintCrossDomainGrant(
  kernel: MissionKernel,
  signKey: CryptoKey,
  kid: string,
  input: IssueGrantInput,
  jti: string,
  operationId: string,
): Promise<{ grant: string; jti: string; audienceScoped: AuthorityEntry[] }> {
  // Derivation gate: throws GateError when non-active/expired/cap-exhausted.
  const admitted = kernel.reserveDerivation(input.missionId, {
    operationId,
    artifactId: jti,
  });
  if (admitted.reservation.kind === "replay" && admitted.reservation.reservation.completion) {
    return JSON.parse(admitted.reservation.reservation.completion) as Awaited<
      ReturnType<typeof issueCrossDomainGrant>
    >;
  }
  // @spec derivation-limits#counted-operations (#935, D772): a grant that
  // fails in process after this call's own reservation was admitted, before
  // it is returned, was never accepted, so the reservation is settled as such
  // and its count returned. A replayed reservation is left as it is: an
  // earlier attempt's grant may have been accepted.
  try {
    return await signAdmittedGrant(kernel, signKey, kid, input, jti, admitted);
  } catch (e) {
    if (admitted.reservation.kind === "reserved") {
      kernel.reconcileDerivation(admitted.reservation.reservation.reservationId, {
        accepted: false,
        authority: IN_PROCESS_NON_ACCEPTANCE,
      });
    }
    throw e;
  }
}

/** The admitted grant: narrowed, signed, and released against its reservation. */
async function signAdmittedGrant(
  kernel: MissionKernel,
  signKey: CryptoKey,
  kid: string,
  input: IssueGrantInput,
  jti: string,
  admitted: ReturnType<MissionKernel["reserveDerivation"]>,
): Promise<{ grant: string; jti: string; audienceScoped: AuthorityEntry[] }> {
  const record: MissionRecord = admitted.record;

  // Containment: the audience-scoped projection draws on the EFFECTIVE set, so
  // a contained capability never crosses the domain boundary. Each scoped
  // entry keeps the approved record entry it was computed from, which the
  // delegation gate resolves to its retained provenance.
  const candidates = kernel.effectiveDelegationCandidates(
    record,
    (e) => input.resourceToAs(e.resource) === input.targetAs,
  );
  const scoped = candidates.map((c) => c.entry);
  if (scoped.length === 0) throw new Error("no audience-scoped authority for the target Resource AS");
  const delegation = input.delegation;
  const delegable =
    delegation && delegation.depth > 0
      ? kernel.delegableEntries(record, candidates, delegation.delegate, delegation.depth)
      : scoped;
  const filtered = input.authorityFilter ? input.authorityFilter(delegable) : delegable;
  if (filtered.length === 0) {
    throw new AuthorityNarrowedToEmptyError("no audience-scoped authority remains for this grant once narrowed");
  }
  // @spec cross-domain#conveyed-delegation (#1374): in both branches, the copy
  // the grant conveys keeps `delegation` only where every retained origin is a
  // committed list. After the gate and the filter, so the current grant's
  // eligibility is the gate's alone; before the requested-authority check, so
  // a request that keeps an omitted `delegation` exceeds the conveyed copy
  // under the subset rule ("introduces delegation the grantor lacks").
  // @spec mission#transformation-capabilities, resource-access#qualified-narrowing
  // (#1377, D1025): "Issuing an entry to an audience other than its original
  // approved audience, including audience projection to a Resource AS, counts
  // as narrowing and needs `narrowing`". An entry crosses the domain only
  // where the declared `narrowing` permits narrowing it from an approved
  // entry, changed (dropping `delegation`, narrowing resources) or not.
  const narrowing = kernel.narrowingDeclaration();
  const carried = conveyedCopy(record, candidates, filtered).filter((e) =>
    record.authority_set.some((approved) => narrowingPermits(narrowing, e, approved) && isSubsetEntry(e, approved)),
  );
  if (carried.length === 0) {
    throw new AuthorityNarrowedToEmptyError("no audience-scoped authority remains that this grant may convey");
  }
  let granted = carried;
  if (input.requestedAuthority !== undefined) {
    if (!isSubsetSetUnderIgnoringCapabilitySources(narrowing, input.requestedAuthority, carried)) {
      throw new RequestedAuthorityExceededError("requested authorization_details exceed the Mission authority for the target");
    }
    granted = projectThroughEffective(input.requestedAuthority, carried);
  }
  input.beforeSign?.();

  const nowS = Math.floor(kernel.nowDate().getTime() / 1000);
  const missionExp = Math.floor(Date.parse(record.expires_at) / 1000);
  const exp = Math.min(nowS + MAX_GRANT_LIFETIME_S, missionExp, input.notAfter ?? Number.POSITIVE_INFINITY);

  // The five legacy claims, in their legacy insertion order. `sub` defaults to
  // the GLOBAL subject; an audience-local `sub` (when passed) replaces it. Any
  // continuation claims below are appended AFTER these, so a legacy call (all
  // continuation fields omitted) serializes byte-identically to before (the
  // pinned TOP-LEVEL key order is unaffected by `mission.subject`, added below).
  const payload: JWTPayload = {
    mission: {
      id: record.id,
      issuer: record.issuer,
      // @spec cross-domain#cross-domain-grant, commitments#disclosure (#2095):
      // the grant carries no `authority_hash`; the approval commitments stay
      // with the record, and the Resource AS checks the authority it receives.
      // @spec cross-domain#cross-domain-grant (#1630, D751): the Mission's
      // `expires_at`, unchanged and never the grant's own `exp`, so a Resource
      // AS issuing further credentials from its local token keeps the Mission's
      // bound. Every grant carries it, a continuation ID-JAG included
      // (continuation#transport-ica, #1589).
      expires_at: record.expires_at,
      // @spec cross-domain#mission-subject, #origin-principal-mapping — the
      // immutable origin principal, carried unchanged so a Resource AS (the
      // ID-JAG RAS) can co-resolve it against the grant's own (iss, sub) at
      // redemption. Always the Mission's GLOBAL subject, never the
      // audience-local `sub` this function may substitute below (the
      // continuation profile's own per-audience value is a distinct
      // resolution mechanism, not a new origin principal).
      subject: record.subject,
    },
    authorization_details: granted,
    cnf: { jkt: input.cnfJkt },
    sub: input.sub !== undefined ? input.sub : record.subject.sub,
    // @spec ID-JAG -04 §3.1 (#1166, D510): the requesting client's
    // registration at the target Resource AS.
    client_id: input.clientId,
  };
  // @spec id-continuation-assertion: opt-in continuation claims.
  if (input.identityContinuationHandle !== undefined) {
    payload.identity_continuation_handle = input.identityContinuationHandle;
  }
  if (input.act !== undefined) {
    payload.act = input.act;
  }
  if (input.authEnvelope !== undefined) {
    // Root envelope carried unchanged; omit any absent sub-field.
    if (input.authEnvelope.auth_time !== undefined) payload.auth_time = input.authEnvelope.auth_time;
    if (input.authEnvelope.acr !== undefined) payload.acr = input.authEnvelope.acr;
    if (input.authEnvelope.amr !== undefined) payload.amr = input.authEnvelope.amr;
  }

  const grant = await new SignJWT(payload)
    .setProtectedHeader({ alg: "ES256", kid, typ: ID_JAG_TYP })
    .setIssuer(record.issuer)
    .setAudience(input.targetAs)
    .setIssuedAt(nowS)
    .setExpirationTime(exp)
    .setJti(jti)
    .sign(signKey);

  kernel.releaseDerivation(admitted.reservation.reservation.reservationId, {
    artifactId: jti,
    ...(input.operationId
      ? { completion: JSON.stringify({ grant, jti, audienceScoped: scoped }) }
      : {}),
  });
  return { grant, jti, audienceScoped: scoped };
}
