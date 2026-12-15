/**
 * @spec cross-domain#validation-at-resource-as, MCP EMA
 *
 * The Resource Authorization Server for the SaaS trust domain. A second AS
 * (its own issuer) that redeems Mission-bound ID-JAGs via the RFC 7523
 * JWT-bearer grant and mints short-lived local access tokens preserving the
 * mission anchors. The lifetime-bounded estate: no PDP; the SaaS RS enforces
 * from the token alone.
 */

import {
  type AuthorityEntry,
  compareInstants,
  instantFromMs,
  isAuthorityEntry,
  narrowToCeiling,
  type EntitlementAuthorityEntry,
  type EntitlementResolver,
  entryOverlapsResource,
  type LocalMappingPolicy,
  narrowToEntitledAuthority,
  type OriginPrincipal,
  parseRfc3339Instant,
  resolveCoResolvedLocalPrincipal,
} from "@mission/core";
import type { Database } from "@mission/store";
import { claimRedemption, openInMemoryRedemptionStore, openRasRedemptionStore } from "./redemption-store.js";

export {
  claimRedemption,
  initRasRedemptionStore,
  openInMemoryRedemptionStore,
  openRasRedemptionStore,
  RAS_REDEMPTION_STORE_OWNER,
  RasRedemptionStoreError,
  rasRedemptionsFromEnv,
  REDEMPTION_RETENTION_MARGIN_S,
} from "./redemption-store.js";
import type { KeyObject } from "node:crypto";
import { createLocalJWKSet, jwtVerify, SignJWT, type CryptoKey, type JWK, type JWSHeaderParameters } from "jose";

export const ID_JAG_TYP = "oauth-id-jag+jwt";
export const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/**
 * @spec runtime#state-freshness — the same small future-skew tolerance the
 * PDP's own dual-axis check applies (evaluate.ts,
 * DEFAULT_FRESHNESS_SKEW_TOLERANCE_SECONDS): absorbs ordinary clock drift
 * without meaningfully widening the entitlement freshness bound.
 */
const FRESHNESS_SKEW_TOLERANCE_MS = 5_000;

/** One trusted issuer's verification keys: fixed, or resolved per grant by `kid`. */
export type RasTrustAnchor =
  | { keys: JWK[] }
  | { resolveKey: (header: JWSHeaderParameters) => Promise<KeyObject | CryptoKey> };

export interface RasConfig {
  /**
   * The origin's synchronous release decision, serialized with revocation.
   * The last authoritative read is the decision point. A cached observation
   * cannot implement this contract. Return true only for this active Mission.
   */
  authorizeRelease: (issuer: string, id: string) => boolean;
  issuer: string;
  /**
   * @spec #1767 (D887): the durable store of single-use claims
   * (`initRasRedemptionStore`). Absent, the claims are in memory and die with
   * the process; a deployment whose issuer keys outlive a RAS restart names
   * one, since persistent keys require persistent consumption records (D366).
   */
  redemptions?: { file: string };
  /** Required destination policy, applied on every redemption before one-time use. */
  localCeiling: readonly AuthorityEntry[];
  localPolicyVersion: string;
  /**
   * Trusted originating Mission issuers -> their keys (issuer trust, local
   * policy): a fixed JWKS, or a key resolver over the issuer's published set
   * (#831 C: `IssuerKeys` from `@mission/core`), which follows a rotation.
   */
  trustedIssuers: Record<string, RasTrustAnchor>;
  signKey: CryptoKey;
  signKid: string;
  localTokenTtlSeconds?: number;
  /** Audience stamped on minted local tokens (the SaaS resource). */
  localTokenAudience?: string;
  /**
   * @spec cross-domain#validation-at-resource-as (S-12): this RAS's own
   * client registration, seeded at construction and keyed by the client's
   * DPoP public-key JWK thumbprint (`jkt`). A key-bound registration IS
   * client authentication here (the same shape as private_key_jwt or
   * DPoP-bound client credentials): redemption authenticates the
   * presenting client by looking up its proven `jkt` in this table and
   * refuses `invalid_client` on an unrecognized key, then mints the
   * matched value as `client_id`. The ID-JAG grant's own `client_id` names
   * the client's registration HERE (ID-JAG -04 Section 3.1) and is checked
   * against this lookup, never used in place of it; nor is the presenter key
   * alone, without a matching registration (#1166, D510). A client whose key is generated after this RAS
   * is constructed is onboarded via {@link ResourceAuthorizationServer.registerClient}.
   */
  registeredClients?: Record<string, string>;
  /**
   * @spec cross-domain#origin-principal-mapping (#539) — the registered
   * origin-to-local mapping table for a BASE ID-JAG (no
   * `identity_continuation_handle`). Consulted for co-resolution: the
   * grant's own `(iss, sub)` and its carried `mission.subject` MUST both
   * resolve, via this table, to the SAME destination-local `sub`. A
   * continuation ID-JAG carries its own already-resolved, per-audience
   * deterministic `sub` (a distinct, separately specified mechanism,
   * {{id-continuation-assertion}}) and is not looked up here.
   */
  mapping: LocalMappingPolicy;
  /**
   * @spec cross-domain#dual-axis (#539) — current entitlement of the
   * destination-local principal, the profile's second axis. Runs on EVERY
   * redemption (base and continuation grant alike), against whichever local
   * `sub` that grant resolves to. An audience-scoped observation authorizes
   * the complete `authorization_details` the grant already carries,
   * unmodified. An observation carrying `authority` (#744) narrows that set
   * per action to the entitled `(resource, action)` pairs, and the minted
   * token carries only the surviving subset (see `EntitlementResolver`'s
   * own doc).
   */
  entitlement: EntitlementResolver;
  /** Independent freshness bound for the entitlement observation, seconds. */
  entitlementStalenessBoundSeconds: number;
  /**
   * @spec resource-access#resource-access-type, #protected-resource-metadata
   * (#1266): per destination resource, the `constraints` keys its resource
   * server is known to enforce, for example from that resource's
   * `mission_constraints_supported` metadata. This is the RAS's only
   * enforcement knowledge: an entry is checked against every listed resource
   * whose tree overlaps it, and one overlapping no listed resource (every
   * entry, when the member is absent) is known to be enforced nowhere. A
   * minted entry carrying a key not known to be enforced is dropped whole,
   * never stripped of the key, which would widen it. An entry with no
   * `constraints` key needs no such knowledge.
   */
  resourceConstraintsSupported?: Readonly<Record<string, readonly string[]>>;
  now?: () => Date;
}

function isConstraintsSupportedMap(value: unknown): value is Readonly<Record<string, readonly string[]>> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  return Object.values(value).every(
    (keys) => Array.isArray(keys) && keys.every((k) => typeof k === "string" && k.length > 0),
  );
}

export class RasError extends Error {
  constructor(readonly code: "invalid_grant" | "invalid_client", message: string) {
    super(message);
  }
}

export class ResourceAuthorizationServer {
  readonly db: Database;
  private now: () => Date;
  private readonly registeredClients: Map<string, string>;
  constructor(private readonly cfg: RasConfig) {
    if (!Array.isArray(cfg.localCeiling) || cfg.localCeiling.length === 0 || !cfg.localCeiling.every(isAuthorityEntry) ||
        cfg.localCeiling.some(e => e.capability_sources !== undefined) || typeof cfg.localPolicyVersion !== "string" || !cfg.localPolicyVersion) {
      throw new Error("RAS local policy must have a version and a non-empty, supported, binding-free ceiling");
    }
    if (cfg.resourceConstraintsSupported !== undefined && !isConstraintsSupportedMap(cfg.resourceConstraintsSupported)) {
      throw new Error("RAS resourceConstraintsSupported must map each resource to an array of constraints keys");
    }
    this.db = cfg.redemptions ? openRasRedemptionStore(cfg.redemptions.file) : openInMemoryRedemptionStore();
    this.now = cfg.now ?? (() => new Date());
    this.registeredClients = new Map(Object.entries(cfg.registeredClients ?? {}));
  }

  /** Release the redemption store: a durable one stays locked until this. */
  close(): void {
    this.db.close();
  }

  /**
   * @spec cross-domain#validation-at-resource-as (S-12): onboard a
   * destination-local client's key after construction, for a client whose
   * key is generated later (e.g. per-session DPoP key material). This IS
   * the RAS's client-registration surface; only a `jkt` registered here
   * (at construction or by this call) authenticates at redemption.
   */
  registerClient(jkt: string, clientId: string): void {
    this.registeredClients.set(jkt, clientId);
  }

  /**
   * Redeem an ID-JAG (JWT-bearer grant). Validates typ, signature against the
   * trusted originating issuer, aud = this RAS, exp, sender-constraint (cnf.jkt
   * vs presenter), one-time jti, and iss == mission.issuer. Separately
   * authenticates the redeeming client against this RAS's own registration
   * (S-12; {{cross-domain#validation-at-resource-as}}), refusing
   * `invalid_client` on an unrecognized presenter key: the grant's
   * sender-constraint alone does NOT establish this.
   *
   * @spec cross-domain#origin-principal-mapping, #dual-axis (#539): for a
   * BASE grant, co-resolves the grant's own `(iss, sub)` and its carried
   * `mission.subject` to a single destination-local principal via the
   * registered mapping table, then confirms that principal's current
   * entitlement, before minting. Never mints `payload.sub` unverified. A
   * continuation ID-JAG (`identity_continuation_handle` present, read only
   * from the VERIFIED payload -- not request-controlled) carries its own
   * already-resolved, per-audience deterministic `sub`
   * ({{id-continuation-assertion}}), a distinct, separately specified
   * identity-resolution mechanism a static mapping table cannot represent
   * (its value is derived fresh per audience, not registered); mapping and
   * co-resolution are skipped for it, but entitlement still runs against
   * whatever local `sub` it presents, so no redemption path mints a local
   * token without an entitlement check.
   *
   * Mints a local token preserving mission.id/issuer/expires_at/subject, never
   * an `authority_hash`, and identifying the authenticated client as `client_id`, after checking
   * that the grant's own `client_id` (the client's registration at this RAS,
   * ID-JAG -04 Section 3.1) identifies that client (#1166, D510).
   */
  async redeem(idJag: string, presenterJkt: string): Promise<{ access_token: string; expires_in: number }> {
    // Peek the issuer to select the trust anchor.
    let unverified: Record<string, unknown>;
    try {
      unverified = JSON.parse(Buffer.from(idJag.split(".")[1] ?? "", "base64url").toString());
    } catch {
      throw new RasError("invalid_grant", "malformed grant");
    }
    // @spec cross-domain#origin-principal-mapping (#539): require a
    // non-empty string iss before it is used as a trust-anchor lookup key
    // or fed into the base grant's co-resolution identity below. A missing
    // or malformed iss was previously fail-closed only incidentally (an
    // unrecognized lookup key denies as "untrusted"); this is now explicit.
    const issuer = unverified.iss;
    if (typeof issuer !== "string" || !issuer) {
      throw new RasError("invalid_grant", "grant missing or malformed iss");
    }
    const anchor = this.cfg.trustedIssuers[issuer];
    if (!anchor) throw new RasError("invalid_grant", "untrusted grant issuer");

    let payload: Record<string, unknown>;
    let header: Record<string, unknown>;
    try {
      const jwks = "resolveKey" in anchor ? anchor.resolveKey : createLocalJWKSet({ keys: anchor.keys } as never);
      const res = await jwtVerify(idJag, jwks, { audience: this.cfg.issuer, issuer, typ: ID_JAG_TYP });
      payload = res.payload as Record<string, unknown>;
      header = res.protectedHeader as Record<string, unknown>;
    } catch (e) {
      throw new RasError("invalid_grant", `grant verification failed: ${(e as Error).message}`);
    }
    if (header.typ !== ID_JAG_TYP) throw new RasError("invalid_grant", "wrong grant typ");

    // @spec cross-domain#origin-principal-mapping: strictly parse the
    // complete Mission claim -- `id`, `issuer`, `expires_at`,
    // and the closed {iss, sub} `subject` member every grant now carries
    // (kernel/cross-domain.ts) -- before either the base or continuation
    // path runs. A missing or malformed profile-required member is a
    // refusal, never a silently dropped or coerced value.
    const mission = payload.mission as
      | { id?: unknown; issuer?: unknown; authority_hash?: unknown; subject?: OriginPrincipal; expires_at?: unknown }
      | undefined;
    if (!mission) throw new RasError("invalid_grant", "grant missing mission claim");
    if (typeof mission.id !== "string" || !mission.id) {
      throw new RasError("invalid_grant", "grant mission claim missing or malformed id");
    }
    if (typeof mission.issuer !== "string" || !mission.issuer) {
      throw new RasError("invalid_grant", "grant mission claim missing or malformed issuer");
    }
    // @spec: the signer MUST be the Mission issuer named by mission.issuer.
    if (mission.issuer !== issuer) throw new RasError("invalid_grant", "grant iss != mission.issuer");
    // @spec cross-domain#cross-domain-grant, commitments#disclosure (#2095):
    // the Resource AS checks the authority it receives without requiring the
    // Mission's `authority_hash`; one a grant carries is never relayed.
    const { authority_hash: _unrelayed, ...localMission } = mission;
    // @spec cross-domain#validation-at-resource-as (#1630, D751): every grant,
    // a continuation ID-JAG included (continuation#transport-ica, #1589), carries
    // the Mission's `expires_at` as an RFC 3339 date-time. An absent or malformed
    // value, or one already elapsed, refuses invalid_grant before the one-time
    // jti is consumed. Elapsed compares the exact instants, fractional seconds
    // included, so a value still ahead within the current second redeems (JWT
    // NumericDates may be fractional, RFC 7519 Section 2). The local token
    // preserves the whole claim, this value included.
    const now = this.now();
    const missionExpiry = parseRfc3339Instant(mission.expires_at);
    if (!missionExpiry) {
      throw new RasError("invalid_grant", "grant mission claim missing or malformed expires_at");
    }
    if (compareInstants(missionExpiry, instantFromMs(now.getTime())) <= 0) {
      throw new RasError("invalid_grant", "grant mission claim expires_at has elapsed");
    }
    const originSubject = mission.subject;
    if (
      !originSubject ||
      typeof originSubject.iss !== "string" ||
      !originSubject.iss ||
      typeof originSubject.sub !== "string" ||
      !originSubject.sub
    ) {
      throw new RasError("invalid_grant", "grant missing or malformed mission.subject");
    }
    // @spec cross-domain#origin-principal-mapping (#539): the grant's own
    // `sub` MUST itself be a non-empty string before either the base or
    // continuation path consumes it. `String(payload.sub)` on an absent
    // value previously coerced to the literal string "undefined", which the
    // continuation path would mint unverified and the base path would carry
    // into co-resolution.
    const grantSub = payload.sub;
    if (typeof grantSub !== "string" || !grantSub) {
      throw new RasError("invalid_grant", "grant missing or malformed sub");
    }

    // Sender-constraint (cnf.jkt) verified against the presenting client:
    // proves the presenter holds the grant's OWN bound key. This is grant
    // validity, not client authentication (S-12; see the lookup below).
    const cnf = payload.cnf as { jkt?: string } | undefined;
    if (!cnf?.jkt) throw new RasError("invalid_grant", "grant not sender-constrained");
    if (cnf.jkt !== presenterJkt) throw new RasError("invalid_grant", "presenter key mismatch");

    // @spec cross-domain#validation-at-resource-as (S-12): authenticate the
    // redeeming client against THIS RAS's own registration, independent of
    // anything the origin AS asserted. A valid, sender-constrained grant is
    // not enough on its own: the presenter key must resolve to a client this
    // RAS recognizes, or redemption fails invalid_client rather than minting a
    // token for an unauthenticated party. Checked before jti consumption so an
    // unrecognized presenter does not burn the grant's one-time use.
    const localClientId = this.registeredClients.get(presenterJkt);
    if (!localClientId) {
      throw new RasError("invalid_client", "unrecognized redeeming client");
    }
    // @spec cross-domain#validation-at-resource-as (#1166, D510; ID-JAG -04
    // Section 4.4.1): the grant's client_id names the client registration at
    // THIS RAS, and MUST identify the client just authenticated. An absent or
    // different value is invalid_grant, checked before jti consumption so a
    // refused redemption never burns the one-time use. The authenticated
    // registration stays the source of the local token's client_id; an equal
    // string at the originating AS is not a conflict.
    if (payload.client_id !== localClientId) {
      throw new RasError("invalid_grant", "grant client_id does not identify the authenticated client");
    }

    const audience = this.cfg.localTokenAudience ?? "http://localhost:4406/mcp";
    // @spec id-continuation-assertion: read only from the payload `jwtVerify`
    // already authenticated against the trusted originating issuer -- never
    // request-controlled, so this branch cannot be forced by a presenter.
    const isContinuation = typeof payload.identity_continuation_handle === "string";

    let localSub: string;
    // The mapping's own validity bound additionally caps the minted token's
    // lifetime for a base grant (below); a continuation grant has no mapping
    // lookup, so no such bound applies.
    let mappingValidUntilMs: number | undefined;
    if (isContinuation) {
      // The continuation profile's own already-resolved, per-audience
      // deterministic subject: not looked up in the mapping table (see the
      // method doc above).
      localSub = grantSub;
    } else {
      // @spec cross-domain#origin-principal-mapping (#539): the grant's own
      // (iss, sub) and mission.subject MUST co-resolve to the SAME
      // destination-local principal. A missing, ambiguous, disabled,
      // future-dated, or expired mapping on EITHER side, or a disagreement
      // between the two, denies uniformly.
      const grantIdentity: OriginPrincipal = { iss: issuer, sub: grantSub };
      const resolved = resolveCoResolvedLocalPrincipal(this.cfg.mapping, grantIdentity, originSubject, audience, now);
      if (!resolved) throw new RasError("invalid_grant", "origin principal mapping failed");
      localSub = resolved.local_sub;
      mappingValidUntilMs = Date.parse(resolved.valid_until);
    }

    // @spec cross-domain#dual-axis (#539): current entitlement of the
    // destination-local principal, independent of Mission-state freshness
    // and (for a base grant) independent of the mapping's own validity
    // bound. Runs for EVERY redemption; a resolver exception is a failed
    // result, not a distinct outcome or an unclassified transport failure.
    let entitlementObservedMs: number | undefined;
    let entitledAuthority: EntitlementAuthorityEntry[] | undefined;
    try {
      const entitlement = await this.cfg.entitlement.resolve({ local: { iss: this.cfg.issuer, sub: localSub }, audience });
      const observedMs = entitlement ? Date.parse(entitlement.observed_at) : NaN;
      const ageMs = now.getTime() - observedMs;
      const current =
        entitlement?.entitled === true &&
        Number.isFinite(observedMs) &&
        ageMs >= -FRESHNESS_SKEW_TOLERANCE_MS &&
        ageMs <= this.cfg.entitlementStalenessBoundSeconds * 1000;
      if (!current) throw new RasError("invalid_grant", "entitlement check failed");
      entitlementObservedMs = observedMs;
      entitledAuthority = entitlement?.authority;
    } catch (e) {
      if (e instanceof RasError) throw e;
      throw new RasError("invalid_grant", "entitlement check failed");
    }

    // @spec cross-domain#dual-axis (#744): the effective authority is the
    // intersection of the verified delegated `authorization_details` and the
    // mapped principal's current entitlement. An audience-scoped
    // observation (no `authority`) mints the grant's set verbatim, as
    // before. An action- and resource-scoped one narrows it per action and
    // mints the surviving subset; only an empty intersection refuses, with
    // the same non-oracular `invalid_grant` an unentitled principal already
    // gets. Computed before the one-time jti is consumed, for the same
    // reason the expiry clamp is.
    const delegated = payload.authorization_details;
    if (!Array.isArray(delegated) || !delegated.length || !delegated.every(isAuthorityEntry)) {
      throw new RasError("invalid_grant", "local policy check failed");
    }
    let mintedAuthority: AuthorityEntry[] = delegated;
    if (entitledAuthority !== undefined) {
      const narrowed = narrowToEntitledAuthority(delegated, entitledAuthority);
      if (narrowed.length === 0) throw new RasError("invalid_grant", "entitlement check failed");
      mintedAuthority = narrowed;
    }

    // #762: the destination policy is an independent third bound, including
    // continuation grants. Refusal must not burn the grant's one-time jti.
    mintedAuthority = narrowToCeiling(mintedAuthority, this.cfg.localCeiling);
    // @spec resource-access#resource-access-type (#1266): emit for a resource
    // only the constraints keys its resource server is known to enforce.
    mintedAuthority = mintedAuthority.filter((entry) => this.constraintsEnforcedFor(entry));
    if (!mintedAuthority.length) throw new RasError("invalid_grant", "local policy check failed");

    // Compute the minted token's clamped expiry BEFORE consuming the
    // grant's one-time use (below): exp never outlives the grant lease, the
    // mapping's own validity bound (base grant), or the entitlement
    // observation's freshness horizon.
    const nowS = Math.floor(now.getTime() / 1000);
    const ttl = this.cfg.localTokenTtlSeconds ?? 120;
    const grantExp = payload.exp;
    // A grant without exp has no acceptance period to retain its claim
    // through (#1767), and would leave the clamp below unbounded.
    if (typeof grantExp !== "number") throw new RasError("invalid_grant", "grant has no exp");
    const entitlementHorizonS = Math.floor((entitlementObservedMs ?? nowS * 1000) / 1000) + this.cfg.entitlementStalenessBoundSeconds;
    const bounds = [nowS + ttl, grantExp, entitlementHorizonS];
    if (mappingValidUntilMs !== undefined) bounds.push(Math.floor(mappingValidUntilMs / 1000));
    const exp = Math.min(...bounds);
    // @spec cross-domain#dual-axis (#539): reject an expired clamp BEFORE
    // consuming the one-time grant. Without this, a valid grant whose
    // tightest bound (mapping validity or entitlement freshness horizon)
    // already lies in the past would still burn its one-time jti, only to
    // produce a token that is already expired on mint.
    if (exp <= nowS) throw new RasError("invalid_grant", "clamped expiry already elapsed");

    const jti = payload.jti;
    if (typeof jti !== "string" || !jti) throw new RasError("invalid_grant", "grant replay or missing jti");

    // Mint a short-lived local token preserving the mission anchors
    // (including the unchanged origin `mission.subject`). Its iss is the
    // RAS; mission.issuer remains the originating AS.
    const token = await new SignJWT({
      mission: localMission,
      authorization_details: mintedAuthority,
      cnf: { jkt: presenterJkt },
      // @spec cross-domain#validation-at-resource-as (S-12, #1166, D510):
      // client_id names the client identity the registration lookup above
      // authenticated; the grant's client_id was checked against it, and the
      // Mission's approved agent never substitutes for it.
      client_id: localClientId,
    })
      .setProtectedHeader({ alg: "ES256", kid: this.cfg.signKid, typ: "at+jwt" })
      .setSubject(localSub)
      .setIssuer(this.cfg.issuer)
      .setAudience(audience)
      .setIssuedAt(nowS)
      .setExpirationTime(exp)
      .sign(this.cfg.signKey);
    // @spec mission-base#receiving-issuer: all asynchronous work, including
    // signing, precedes the origin's decision. Never spend a refused grant.
    const releaseS = Math.floor(this.now().getTime() / 1000);
    let authorized = false;
    try {
      authorized = this.cfg.authorizeRelease(issuer, mission.id);
    } catch {
      // The origin could not establish an active Mission.
    }
    if (authorized !== true || exp <= releaseS) throw new RasError("invalid_grant", "grant unavailable at release");
    if (!claimRedemption(this.db, issuer, jti, grantExp, releaseS)) {
      throw new RasError("invalid_grant", "grant replay or missing jti");
    }
    return { access_token: token, expires_in: exp - releaseS };
  }

  /**
   * Whether every `constraints` key of `entry` is one each resource it
   * applies to is known to enforce. The listed resources it applies to are
   * those whose resource tree overlaps it ({@link entryOverlapsResource}): the
   * one it names, a listed resource serving the finer resource it names, and
   * each listed resource within a `prefix` entry's base. An entry overlapping
   * no listed resource is known to be enforced nowhere, so only an entry with
   * no key passes then: the RAS never assumes support it was not given.
   */
  private constraintsEnforcedFor(entry: AuthorityEntry): boolean {
    const keys = Object.keys(entry.constraints ?? {});
    if (keys.length === 0) return true;
    const supported = this.cfg.resourceConstraintsSupported ?? {};
    const overlapping = Object.keys(supported).filter((resource) => entryOverlapsResource(entry, resource));
    if (overlapping.length === 0) return false;
    return overlapping.every((resource) => keys.every((key) => (supported[resource] ?? []).includes(key)));
  }

  /** @spec MCP EMA: the RAS declares enterprise-managed auth in its metadata. */
  metadata(): Record<string, unknown> {
    return {
      issuer: this.cfg.issuer,
      grant_types_supported: [JWT_BEARER_GRANT],
      // @spec id-continuation-assertion — the RAS redeems a continuation ID-JAG
      // with the same JWT-bearer grant as a base one, but it binds no
      // identity_continuation_handle to the local token it mints and has no
      // jwt-dpop redemption, so it advertises only the base profile, not
      // id-jag-continuation (ICA -02 5.2, 7.2).
      authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:id-jag"],
      "io.modelcontextprotocol/enterprise-managed-authorization": { enabled: true },
    };
  }
}
