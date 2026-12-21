/**
 * @spec authority-server#mission-join rule 2, authority-server#join-disclosure,
 * status#mission-status-response, status#mission-status-caching (#818)
 *
 * The PDP's own read of a remote Mission state source: the signed Mission
 * Status operation of the Mission's issuer, over HTTP, with no handle on the
 * issuer's store. "The PDP MUST resolve the referenced Mission through the
 * MAS's Mission Status operation" and treat the MAS as the Mission state
 * source, failing closed when state cannot be established.
 *
 * - One verifier. A response is verified by
 *   {@link verifyMissionStatusResponse}, the same function the PEP-carried
 *   `assertion` is verified by: the Status media type, a declared key, `iss`,
 *   `aud` equal to this PDP's enforcement scope, `exp`, the requested Mission
 *   under that issuer, and a signed `fresh_until`. This module adds only what
 *   its own read needs: the request's `nonce` echoed, an `iat` not in the
 *   future and a `fresh_until` not already passed, a recognized `state`, and
 *   the members the view is built from.
 * - The envelope `sub` is this PDP's own client identifier (consumer check
 *   6): a response signed for another caller is refused (#1407).
 * - One transport, selected once from the issuer's validated metadata
 *   ({@link selectStatusTransport}, W2 slice 4, D1447) and never changed by a
 *   failed read: no read falls back from the signed GET to the Status POST.
 * - The signed GET (status#mission-status-request). A GET of the Mission's
 *   record at the advertised `mission_record_endpoint`, the identifier one
 *   percent-encoded path segment (a dot segment is refused, and the built URL
 *   is checked to stay that one segment under the endpoint), accepting only
 *   the signed media type, with a fresh `Mission-Nonce` and this PDP's
 *   enforcement scope as `Mission-Audience`. Its credential is an endpoint
 *   token, `mission:read` for the record endpoint as its resource, which the
 *   PDP obtains by the client credentials grant at the advertised
 *   `token_endpoint`, authenticated by private-key JWT (RFC 7523,
 *   {@link privateKeyJwtClient}), and holds until its `expires_in`. A token
 *   the endpoint refuses (401) is replaced once within the same read.
 * - The legacy Status POST, while an issuer advertises only
 *   `mission_status_endpoint` (removed with that route, D1441). An HTTPS POST
 *   with an `application/x-www-form-urlencoded` body carrying `mission_id`,
 *   `audience` (this PDP's enforcement scope) and a fresh `nonce`, the PDP
 *   authenticated by private-key JWT as a client holding the `mission_status`
 *   grant: a fresh client assertion per read, `aud` the issuer identifier.
 *   The Mission identifier travels in the body, never in the URL.
 * - Bounded. One deadline covers signing, obtaining a token, connecting, the
 *   headers and the body; each body is read through a byte cap, and a
 *   redirect is never followed, so neither a client assertion nor a token
 *   leaves for another origin.
 * - Fail closed. Every failure is a typed result, never a throw, and never
 *   cached: no negative entry outlives the request that met it.
 * - Relied on only within the signed bounds. Every observation `resolve`
 *   returns, read now or reused from the cache, is within each bound at that
 *   instant: its reliance bound (before its signed `fresh_until` and `exp`,
 *   within `iat` plus the issuer's advertised `mission_max_stale_seconds`,
 *   and, for `active`, before the Mission's `expires_at`), and within the
 *   caller's own `maxAgeSeconds` (its action class's staleness window), with
 *   no skew allowance on any of them
 *   ({@link MissionStatusResolver.boundPassed}). An observation read now that
 *   is already past one is refused `stale` and not cached.
 * - A failed read changes nothing held. A failure, transient or not, never
 *   refreshes, extends or replaces a cached answer: one still within its
 *   bounds keeps serving non-fresh reads until its original bound, and none
 *   serves past it. The cache is keyed on the Mission under this resolver's one
 *   issuer and enforcement scope; `fresh: true` bypasses it and reads the
 *   source now. An older observation never replaces a newer one.
 *
 * The view: `authorization_details` is the audience-scoped EFFECTIVE set the
 * issuer projects, so it carries no containment or discharge delta; an entry
 * contained or discharged at the issuer is simply absent, and an action it
 * covered is outside the Authority Set. Each entry's recorded `delegation` is
 * mapped to `join_delegation` by {@link deriveJoinDelegation}, the same
 * adapter the in-process loader uses. `subject` and `client_id` are present
 * exactly when the issuer disclosed them (Join Disclosure): to a caller it has
 * not enrolled for this enforcement scope it discloses neither, and the view
 * then carries neither.
 */

import { IssuerKeys, type IssuerKeysFetch } from "@mission/core";
import { type KeyObject, randomUUID } from "node:crypto";
import { createLocalJWKSet, type JSONWebKeySet, type JWTVerifyGetKey, SignJWT } from "jose";
import { deriveJoinDelegation, type KernelDelegationPolicy } from "./mas-join.js";
import type { AuthorityEntry, MissionView } from "./policy-view.js";
import { excludingCompromised, HistoricalKeySetHolder } from "./historical-key-set.js";
import { verifyMissionStatusResponse } from "./state-observation.js";

/** @spec status#mission-status-errors: the states a Mission Status Response reports. */
export const MISSION_STATUS_STATES: ReadonlySet<string> = new Set(["active", "suspended", "terminated"]);

/** @spec status#mission-status-caching: the consumer's clock-skew allowance, seconds. */
export const MISSION_STATUS_SKEW_SECONDS = 30;

/**
 * The Mission as this PDP's Status read established it: the members a
 * Mission Status Response carries, with `subject` and `client_id` only where
 * the issuer disclosed them, and no containment or discharge delta.
 */
export type StatusMissionView = Omit<MissionView, "subject" | "client_id" | "containment" | "discharged"> & {
  subject?: { iss: string; sub: string };
  client_id?: string;
};

export interface ResolvedMission {
  ok: true;
  view: StatusMissionView;
  /** The signed observation point (`iat`), epoch milliseconds: when the issuer observed this state. */
  observedAtMs: number;
  /** The signed `mission.fresh_until`, epoch milliseconds. */
  freshUntilMs: number;
  /**
   * @spec status#mission-status-caching: the end of reliance on this
   * observation, epoch milliseconds: the earliest of its signed
   * `fresh_until`, its `exp`, its `iat` plus the issuer's advertised
   * `mission_max_stale_seconds` and, for `active`, the Mission's
   * `expires_at`. A permit relying on it ends no later.
   */
  relianceBoundMs: number;
  /** Whether this answer was read from the source for this call, or reused from the cache. */
  source: "fetched" | "cached";
}

/**
 * Why no state was established. `unavailable`: no usable answer arrived (a
 * transport failure, the deadline, a body over the cap, a redirect, a status
 * other than 200, 400, 401, 403 and 404, a 400 other than `invalid_client`,
 * or a token response that grants no Bearer token). `unauthorized`: the issuer
 * refused this PDP's client authentication or its endpoint token (400
 * `invalid_client`, a token endpoint's refusal of the client or the grant, or
 * 401 or 403). `not_found`: the issuer's anti-oracle not-found, a reference
 * naming another issuer, or an identifier no record URL carries as one
 * segment (`.` and `..`).
 * `unverifiable`: a response arrived and did not verify or did not carry a
 * usable view. `stale`: a response verified, but the observation it carries
 * is already past a reliance bound (its signed `fresh_until` or `exp`,
 * `mission_max_stale_seconds`, the Mission's `expires_at` for `active`, or
 * the caller's `maxAgeSeconds`).
 *
 * @spec status#mission-status-failures: none of these is evidence that the
 * Mission terminated; each only leaves the decision without state.
 */
export type MissionStatusFailure = "unavailable" | "unauthorized" | "not_found" | "unverifiable" | "stale";

export interface UnresolvedMission {
  ok: false;
  reason: MissionStatusFailure;
  /** A diagnostic naming the check that failed; never parsed. */
  detail: string;
}

export type MissionStatusResolution = ResolvedMission | UnresolvedMission;

export interface MissionStatusResolverOptions {
  /** The Mission issuer this resolver reads: the only `issuer` a reference resolves under, and the expected `iss`. */
  issuer: string;
  /** How this resolver reads, selected from the issuer's validated metadata ({@link selectStatusTransport}). */
  transport: StatusTransport;
  /** This PDP's enforcement scope: the request's audience and the response's expected `aud`. */
  audience: string;
  /** The issuer's published status-response keys, restricted to the declared ones ({@link declaredStatusKeys}). */
  keys: JWTVerifyGetKey;
  /**
   * This PDP's client authentication: at the token endpoint for its endpoint
   * token (signed GET), or at the Status endpoint as a client holding the
   * `mission_status` grant (Status POST).
   */
  client: StatusClientCredential;
  /** The issuer's advertised `mission_max_stale_seconds`. */
  maxStaleSeconds: number;
  /** The deadline for one read, connection to last body byte, milliseconds. */
  timeoutMs: number;
  /** The largest response body read, bytes. */
  maxResponseBytes: number;
  /** The resolver's clock. Defaults to the system clock. */
  now?: () => Date;
  /** The HTTP client. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}

export interface ResolveOptions {
  /** Read the source now, whatever the cache holds (a commit-phase decision). */
  fresh?: boolean;
  /** The longest the caller relies on an observation, seconds (its class's staleness window). */
  maxAgeSeconds?: number;
}

/**
 * The status-response keys an issuer publishes at its `jwks_uri`, restricted
 * to the declared key identifiers: a key the issuer publishes for another
 * purpose (its access-token key, say) never verifies a Status response.
 */
export function declaredStatusKeys(jwks: JSONWebKeySet, kids: readonly string[]): JWTVerifyGetKey {
  return createLocalJWKSet({ keys: jwks.keys.filter((k) => typeof k.kid === "string" && kids.includes(k.kid)) });
}

/**
 * @spec #831 C2: {@link declaredStatusKeys} over the issuer's published set
 * rather than a snapshot, held through `IssuerKeys` (`@mission/core`): only
 * the declared `kid`s, refreshed within the freshness the issuer declares and
 * refused rather than reused when it cannot be revalidated, so a Status key
 * rotation is followed without a restart once the declared `kid`s list the
 * new one: `trust` replaces them while the consumer runs (D825), taking
 * effect at the next verification.
 */
export function refreshingStatusKeys(
  jwksUri: string,
  kids: readonly string[],
  opts: {
    algs: readonly string[];
    now?: () => number;
    fetch?: IssuerKeysFetch;
    /**
     * @spec status#historical-key-set (#831 B3): the issuer's
     * `mission_historical_jwks_uri`, from its validated metadata. With it,
     * `keys` refuses a key the held set lists, and `historical` holds the set
     * for audit verification.
     */
    historical?: { uri: string; issuer: string };
  },
): { keys: JWTVerifyGetKey; trust: (kids: readonly string[]) => void; historical?: HistoricalKeySetHolder } {
  const held = new IssuerKeys({
    jwksUri,
    roles: { status: { kids, algs: opts.algs } },
    ...(opts.now ? { now: opts.now } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
  });
  const current = held.resolver("status") as unknown as JWTVerifyGetKey;
  const trust = (next: readonly string[]) => held.setRoles({ status: { kids: next, algs: opts.algs } });
  if (!opts.historical) return { keys: current, trust };
  // The set verifies under the configured Status keys themselves, never under
  // the resolver that consults it.
  const historical = new HistoricalKeySetHolder({
    uri: opts.historical.uri,
    issuer: opts.historical.issuer,
    statusKeys: current,
    algs: opts.algs,
    ...(opts.now ? { now: opts.now } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
  });
  return { keys: excludingCompromised(current, historical), trust, historical };
}

/** @spec status#mission-status-request: the signed GET's one acceptable media type. */
export const SIGNED_STATUS_MEDIA_TYPE = "application/mission-status-response+jwt";

/** @spec mission-base#management: the endpoint token's scope for a read at the record endpoint. */
export const RECORD_READ_SCOPE = "mission:read";

/**
 * @spec status#as-metadata, mission-base#metadata (W2 slice 4, D1447): how a
 * consumer reads one issuer's Mission state. Selected once, from that
 * issuer's validated metadata; a resolver holds exactly one.
 */
export type StatusTransport =
  | {
      kind: "signed-get";
      /** The record endpoint the issuer advertises: the resource every endpoint token is requested for. */
      recordEndpoint: string;
      tokenEndpoint: string;
      /** Where reads go when relocated ({@link relocatedReadEndpoint}); absent, they go to `recordEndpoint`. */
      readEndpoint?: string;
    }
  | { kind: "status-post"; statusEndpoint: string };

const isUrl = (v: unknown): v is string => typeof v === "string" && URL.canParse(v);

/**
 * @spec status#as-metadata (W2 slice 4, D1447): the transport an issuer's
 * validated metadata selects, or an error naming why none is.
 *
 * | Metadata | Transport |
 * |---|---|
 * | `mission_status_supported: true` and its required members | signed GET |
 * | `mission_status_endpoint` alone | Status POST, until that route is removed |
 * | both | signed GET |
 * | `mission_status_supported: true` with a required member missing | refused, whatever else is advertised |
 * | neither | refused |
 *
 * The signed GET's required members: `mission_record_endpoint` and
 * `token_endpoint`, each a URL, and a `mission_status_signing_alg_values_supported`
 * that lists an algorithm in `algs` (the algorithms this consumer verifies
 * Status responses with; `none` never counts). `mission_record_endpoint`
 * alone does not select it: Status support is its own declaration. A
 * `mission_status_supported` that is present and not a boolean is refused as
 * a declaration that cannot be read.
 */
export function selectStatusTransport(metadata: Record<string, unknown>, algs: readonly string[]): StatusTransport {
  const supported = metadata.mission_status_supported;
  if (supported !== undefined && typeof supported !== "boolean") {
    throw new Error("advertises a mission_status_supported that is not a boolean");
  }
  if (supported === true) {
    const missing: string[] = [];
    if (!isUrl(metadata.mission_record_endpoint)) missing.push("mission_record_endpoint");
    if (!isUrl(metadata.token_endpoint)) missing.push("token_endpoint");
    const listed = metadata.mission_status_signing_alg_values_supported;
    if (!Array.isArray(listed) || !listed.some((a) => typeof a === "string" && a !== "none" && algs.includes(a))) {
      missing.push("a mission_status_signing_alg_values_supported value this consumer verifies");
    }
    if (missing.length > 0) throw new Error(`advertises signed Mission Status without ${missing.join(", ")}`);
    return {
      kind: "signed-get",
      recordEndpoint: metadata.mission_record_endpoint as string,
      tokenEndpoint: metadata.token_endpoint as string,
    };
  }
  if (isUrl(metadata.mission_status_endpoint)) return { kind: "status-post", statusEndpoint: metadata.mission_status_endpoint };
  throw new Error("advertises no mission_status_endpoint and no signed Mission Status");
}

/**
 * The selected transport with its read endpoint relocated (a test's proxy or
 * double), its kind and every other member kept: a relocation never changes
 * which transport reads. A signed GET keeps its advertised `recordEndpoint`,
 * so its endpoint token is still requested for the record endpoint the
 * issuer names; only the reads go to `endpoint`.
 */
export function relocatedReadEndpoint(transport: StatusTransport, endpoint: string): StatusTransport {
  return transport.kind === "signed-get" ? { ...transport, readEndpoint: endpoint } : { ...transport, statusEndpoint: endpoint };
}

/** One Mission issuer's Mission Status read, as a consumer configures it ({@link missionStatusIssuer}). */
export interface MissionStatusIssuer {
  /** The issuer's validated metadata document. */
  metadata: Record<string, unknown>;
  /** The transport that metadata selects ({@link selectStatusTransport}). */
  transport: StatusTransport;
  /** The declared Status keys at its `jwks_uri`, and the means to replace the declared `kid`s ({@link refreshingStatusKeys}). */
  keys: JWTVerifyGetKey;
  trust: (kids: readonly string[]) => void;
  /** Its historical key set, held for audit verification, when its metadata advertises one. */
  historical?: HistoricalKeySetHolder;
}

/**
 * @spec status#mission-status (#1724 D5): a consumer resolves the Mission
 * Status endpoint "from the expected issuer, which comes from its own issuer
 * trust or configuration, never from the response under verification". The
 * issuer is `expected`; its metadata is validated as RFC 8414 Section 3.3
 * requires, its `issuer` equal to the identifier the consumer looked up; the
 * endpoint is the one that metadata advertises; and responses verify only
 * under the declared Status `kids` at that metadata's `jwks_uri`.
 *
 * `location` is where the consumer's configuration says the issuer's metadata
 * is served: the issuer identifier itself unless the deployment places it
 * elsewhere (the MAS pilot names its MAS by URL). `read` fetches one JSON
 * document. Metadata for another issuer, selecting no transport
 * ({@link selectStatusTransport}, with `algs`), or advertising no `jwks_uri`,
 * is refused, naming why.
 *
 * @spec status#historical-key-set (#831 B3, D901): where the validated
 * metadata advertises `mission_historical_jwks_uri`, `keys` refuses a key the
 * set it holds lists, though the cached `jwks_uri` still carries it; a member
 * that is present but not a URL is refused rather than ignored.
 */
export async function missionStatusIssuer(
  expected: string,
  opts: {
    read: (url: string) => Promise<unknown>;
    location?: string;
    kids: readonly string[];
    algs: readonly string[];
    now?: () => number;
    fetch?: IssuerKeysFetch;
  },
): Promise<MissionStatusIssuer> {
  const at = (opts.location ?? expected).replace(/\/$/, "");
  const metadata = await opts.read(`${at}/.well-known/openid-configuration`);
  if (!isRecord(metadata) || metadata.issuer !== expected) {
    const named = isRecord(metadata) ? String(metadata.issuer) : "nothing";
    throw new Error(`the issuer metadata at ${at} names ${named}, not the expected issuer ${expected}`);
  }
  let transport: StatusTransport;
  try {
    transport = selectStatusTransport(metadata, opts.algs);
  } catch (e) {
    throw new Error(`the issuer at ${at} ${e instanceof Error ? e.message : String(e)}`);
  }
  if (typeof metadata.jwks_uri !== "string") throw new Error(`the issuer at ${at} advertises no jwks_uri`);
  const historicalUri = metadata.mission_historical_jwks_uri;
  if (historicalUri !== undefined && (typeof historicalUri !== "string" || !URL.canParse(historicalUri))) {
    throw new Error(`the issuer at ${at} advertises a mission_historical_jwks_uri that is not a URL`);
  }
  const { keys, trust, historical } = refreshingStatusKeys(metadata.jwks_uri, opts.kids, {
    algs: opts.algs,
    ...(opts.now ? { now: opts.now } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
    ...(historicalUri !== undefined ? { historical: { uri: historicalUri, issuer: expected } } : {}),
  });
  return {
    metadata,
    transport,
    keys,
    trust,
    ...(historical ? { historical } : {}),
  };
}

/**
 * @spec status#mission-status-authentication: a client of the Mission Status
 * endpoint that authenticates by private-key JWT (RFC 7523).
 */
export interface StatusClientCredential {
  /** The client identifier: the assertion's `iss` and `sub`, and the `sub` a response to it carries. */
  clientId: string;
  /** A fresh client assertion for one request. */
  assertion: () => Promise<string>;
}

const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/**
 * @spec status#mission-status-authentication: a private-key-JWT client: each
 * assertion has `iss` and `sub` the client identifier, `aud` the issuer
 * identifier as its sole value, a fresh `jti`, an `exp` a minute away, and
 * the JWS `typ` `client-authentication+jwt`, the explicit type the client
 * SHOULD set.
 */
export function privateKeyJwtClient(opts: {
  clientId: string;
  issuer: string;
  privateKey: CryptoKey | KeyObject | Uint8Array;
  kid: string;
  alg?: string;
  now?: () => Date;
}): StatusClientCredential {
  return {
    clientId: opts.clientId,
    assertion: async () => {
      const iat = Math.floor((opts.now?.() ?? new Date()).getTime() / 1000);
      return new SignJWT({ jti: randomUUID() })
        .setProtectedHeader({ alg: opts.alg ?? "ES256", kid: opts.kid, typ: "client-authentication+jwt" })
        .setIssuer(opts.clientId)
        .setSubject(opts.clientId)
        .setAudience(opts.issuer)
        .setIssuedAt(iat)
        .setExpirationTime(iat + 60)
        .sign(opts.privateKey);
    },
  };
}

const fail = (reason: MissionStatusFailure, detail: string): UnresolvedMission => ({ ok: false, reason, detail });

/**
 * @spec mission-base#management: the Mission's record URL, its identifier one
 * percent-encoded segment directly under the record endpoint, or `undefined`
 * where no URL carries it as one. A dot segment is removed or climbed by URL
 * resolution, so `.` and `..` are refused, and the built URL is checked to
 * keep the endpoint's origin and to add that one segment and nothing else.
 */
export function missionRecordUrl(recordEndpoint: string, id: string): string | undefined {
  if (id === "" || id === "." || id === "..") return undefined;
  const endpoint = new URL(recordEndpoint);
  const segment = encodeURIComponent(id);
  const path = `${endpoint.pathname.replace(/\/$/, "")}/${segment}`;
  const url = new URL(path, endpoint.origin);
  if (url.origin !== endpoint.origin || url.pathname !== path || url.search !== "" || url.hash !== "") return undefined;
  return url.href;
}

/** @spec status#mission-status-request: a `Mission-Audience` value, as the record endpoint parses one. */
const MISSION_AUDIENCE_SYNTAX = /^[!-+\--~]{1,2048}$/;

/** The token endpoint's errors that refuse this client or its grant, rather than leave the request unanswered. */
const TOKEN_REFUSALS: ReadonlySet<string> = new Set([
  "invalid_client",
  "unauthorized_client",
  "invalid_grant",
  "invalid_scope",
  "invalid_target",
]);

/** The largest token response read, bytes. */
const MAX_TOKEN_RESPONSE_BYTES = 16 * 1024;

/** How long before its `expires_in` a held endpoint token is replaced, seconds, at most half its lifetime. */
const TOKEN_REPLACE_MARGIN_SECONDS = 30;

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** A recorded `delegation` member the join adapter can map, or `undefined` for anything else. */
function delegationOf(value: unknown): KernelDelegationPolicy | undefined {
  if (!isRecord(value)) return undefined;
  if (!Number.isSafeInteger(value.max_depth) || (value.max_depth as number) < 0) return undefined;
  if (value.allowed_delegates === undefined) return { max_depth: value.max_depth as number };
  if (!Array.isArray(value.allowed_delegates)) return undefined;
  const matchers: Array<{ sub?: string; sub_profile?: string }> = [];
  for (const m of value.allowed_delegates) {
    if (!isRecord(m)) return undefined;
    if (m.sub !== undefined && typeof m.sub !== "string") return undefined;
    if (m.sub_profile !== undefined && typeof m.sub_profile !== "string") return undefined;
    matchers.push({
      ...(typeof m.sub === "string" ? { sub: m.sub } : {}),
      ...(typeof m.sub_profile === "string" ? { sub_profile: m.sub_profile } : {}),
    });
  }
  return { max_depth: value.max_depth as number, allowed_delegates: matchers };
}

/** One `authorization_details` entry as a view entry, or `undefined` when its keyed members are unusable. */
function entryOf(value: unknown): AuthorityEntry | undefined {
  if (!isRecord(value)) return undefined;
  if (typeof value.type !== "string" || typeof value.resource !== "string") return undefined;
  if (!Array.isArray(value.actions) || !value.actions.every((a) => typeof a === "string")) return undefined;
  if (value.delegation === undefined) return value as unknown as AuthorityEntry;
  const delegation = delegationOf(value.delegation);
  if (delegation === undefined) return undefined;
  return { ...(value as unknown as AuthorityEntry), join_delegation: deriveJoinDelegation(delegation) };
}

/** The view a verified response's members build, or a diagnostic naming the unusable member. */
function viewOf(
  missionId: string,
  issuer: string,
  mission: Record<string, unknown>,
  details: unknown,
): StatusMissionView | string {
  if (typeof mission.state !== "string" || !MISSION_STATUS_STATES.has(mission.state)) return "state";
  if (!Number.isSafeInteger(mission.version) || (mission.version as number) < 1) return "version";
  // OPTIONAL on the wire, REQUIRED here: the PDP's `policy_view_id` commits it.
  if (typeof mission.authority_hash !== "string" || mission.authority_hash === "") return "authority_hash";
  const subject = mission.subject;
  if (subject !== undefined && !(isRecord(subject) && typeof subject.iss === "string" && typeof subject.sub === "string")) {
    return "subject";
  }
  if (mission.client_id !== undefined && (typeof mission.client_id !== "string" || mission.client_id === "")) return "client_id";
  // Absent is the empty set; present, it is an array.
  const listed: unknown[] | undefined = Array.isArray(details) ? details : details === undefined ? [] : undefined;
  if (listed === undefined) return "authorization_details";
  const authoritySet: AuthorityEntry[] = [];
  for (const raw of listed) {
    const entry = entryOf(raw);
    if (entry === undefined) return "authorization_details entry";
    authoritySet.push(entry);
  }
  return {
    id: missionId,
    issuer,
    state: mission.state,
    version: mission.version as number,
    authority_hash: mission.authority_hash,
    authority_set: authoritySet,
    ...(isRecord(subject) ? { subject: { iss: subject.iss as string, sub: subject.sub as string } } : {}),
    ...(typeof mission.client_id === "string" ? { client_id: mission.client_id } : {}),
  };
}

/**
 * The body, decoded, or `undefined` once it passes `max` bytes. Counted as
 * it arrives, whatever length the response declares, and abandoned at the cap.
 */
async function readCapped(res: Response, max: number): Promise<string | undefined> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/**
 * `p`'s value, unless `signal` aborts first: then it rejects at once, and a
 * value `p` yields later is dropped (#1492 review).
 */
function untilAborted<T>(p: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    p.catch(() => {});
    return Promise.reject(signal.reason);
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

/** A verified observation as the cache holds it: the resolution, and the signed bounds it is held to. */
type CachedMission = Omit<ResolvedMission, "source"> & {
  /** The signed `exp`, epoch milliseconds. */
  expMs: number;
  /** For `active`, the Mission's signed `expires_at`, epoch milliseconds. */
  activeUntilMs?: number;
};

/** The caller's view of a held observation: the resolution members only. */
const resolution = (c: CachedMission, source: ResolvedMission["source"]): ResolvedMission => ({
  ok: true,
  view: c.view,
  observedAtMs: c.observedAtMs,
  freshUntilMs: c.freshUntilMs,
  relianceBoundMs: c.relianceBoundMs,
  source,
});

/**
 * A resolver for one Mission issuer and one enforcement scope. Construct one
 * per (issuer, scope) pair; its cache never answers for another.
 */
export class MissionStatusResolver {
  private readonly cache = new Map<string, CachedMission>();
  private readonly now: () => Date;
  private readonly http: typeof fetch;
  private readonly toleranceSeconds: number;
  /** The signed GET's endpoint token, held until shortly before its `expires_in`. */
  private token: { value: string; untilMs: number } | undefined;

  /** The one transport this resolver reads over, fixed at construction. */
  get transportKind(): StatusTransport["kind"] {
    return this.opts.transport.kind;
  }

  constructor(private readonly opts: MissionStatusResolverOptions) {
    for (const [name, value] of [
      ["maxStaleSeconds", opts.maxStaleSeconds],
      ["timeoutMs", opts.timeoutMs],
      ["maxResponseBytes", opts.maxResponseBytes],
    ] as const) {
      if (!Number.isFinite(value) || value <= 0) throw new Error(`MissionStatusResolver: ${name} must be a positive number`);
    }
    if (!opts.client?.clientId) throw new Error("MissionStatusResolver: a client credential is required");
    const transport = opts.transport;
    if (transport?.kind === "signed-get") {
      if (!URL.canParse(transport.recordEndpoint) || !URL.canParse(transport.tokenEndpoint)) {
        throw new Error("MissionStatusResolver: recordEndpoint and tokenEndpoint must be URLs");
      }
      for (const [name, value] of [
        ["recordEndpoint", transport.recordEndpoint],
        ["readEndpoint", transport.readEndpoint],
      ] as const) {
        if (value === undefined) continue;
        if (!URL.canParse(value)) throw new Error(`MissionStatusResolver: ${name} must be a URL`);
        const at = new URL(value);
        if (at.search !== "" || at.hash !== "") throw new Error(`MissionStatusResolver: ${name} must carry no query or fragment`);
      }
      if (!MISSION_AUDIENCE_SYNTAX.test(opts.audience)) {
        throw new Error("MissionStatusResolver: audience cannot travel as Mission-Audience");
      }
    } else if (transport?.kind === "status-post") {
      if (!URL.canParse(transport.statusEndpoint)) throw new Error("MissionStatusResolver: statusEndpoint must be a URL");
    } else {
      throw new Error("MissionStatusResolver: a transport is required");
    }
    this.now = opts.now ?? (() => new Date());
    this.http = opts.fetch ?? fetch;
    // @spec status#mission-status-response check 9: up to 30 seconds of
    // clock skew on `iat` and `exp` at receipt, which decides acceptance
    // only, never reliance (status#mission-status-caching). Capped locally
    // at the issuer's advertised `mission_max_stale_seconds` as well.
    this.toleranceSeconds = Math.min(MISSION_STATUS_SKEW_SECONDS, opts.maxStaleSeconds);
  }

  /**
   * The cached answer for the referenced Mission, only while it is within
   * every reliance bound at this instant ({@link boundPassed}); `undefined`
   * otherwise. Synchronous and never reads the source: a caller that must
   * answer without awaiting (#818, D560) relies on what an earlier
   * {@link resolve} established, and on nothing once that has lapsed.
   */
  peek(ref: { id: string; issuer: string }, maxAgeSeconds?: number): ResolvedMission | undefined {
    if (ref.issuer !== this.opts.issuer) return undefined;
    const cached = this.cache.get(ref.id);
    if (cached === undefined || this.boundPassed(cached, maxAgeSeconds) !== undefined) return undefined;
    return resolution(cached, "cached");
  }

  /**
   * The referenced Mission's state and view, from the cache within its
   * bounds or from the issuer now. Never throws.
   */
  async resolve(ref: { id: string; issuer: string }, options: ResolveOptions = {}): Promise<MissionStatusResolution> {
    if (ref.issuer !== this.opts.issuer) return fail("not_found", "reference names another issuer");
    if (ref.id === "") return fail("not_found", "reference names no Mission");
    if (options.fresh !== true) {
      const cached = this.cache.get(ref.id);
      if (cached !== undefined && this.boundPassed(cached, options.maxAgeSeconds) === undefined) {
        return resolution(cached, "cached");
      }
    }
    const read = await this.read(ref.id);
    // @spec status#mission-status-failures: a failed read establishes nothing
    // and touches nothing held; a cached answer stays within its original
    // bound, never refreshed or extended by the attempt.
    if (!read.ok) return read;
    // An answer read now is held to the same bounds as one reused from the
    // cache: a verified but already-old observation is relied on for nothing,
    // and is not cached.
    const passed = this.boundPassed(read, options.maxAgeSeconds);
    if (passed !== undefined) return fail("stale", passed);
    const held = this.cache.get(ref.id);
    // An older observation never replaces a newer one: a slow read that
    // completes after a later one does not roll the cached state back.
    if (
      held === undefined ||
      read.observedAtMs > held.observedAtMs ||
      (read.observedAtMs === held.observedAtMs && read.view.version >= held.view.version)
    ) {
      this.cache.set(ref.id, read);
    }
    return resolution(read, "fetched");
  }

  /**
   * The ONE place the reliance bounds live, for an observation read now and
   * one reused from the cache alike: the first bound it has passed at this
   * instant, or `undefined` while it is within all of them. Its reliance
   * bound (@spec status#mission-status-caching "Reliance bound"): before its
   * signed `fresh_until` and its `exp`, never relied on as `active` at or
   * after the Mission's `expires_at`, and no older than `iat` plus the
   * issuer's `mission_max_stale_seconds`; and no older than the caller's
   * `maxAgeSeconds` where it gives one. No skew allowance on any bound: the
   * profile's allowance is a MAY on `fresh_until` alone and never extends
   * `exp`, `expires_at` or the ceiling, and the decision point's own window
   * check (`ageMs > enforceableWindowMs`) allows none either; an `iat`
   * slightly in the future, accepted at verification, is younger than every
   * bound.
   */
  private boundPassed(entry: CachedMission, maxAgeSeconds: number | undefined): string | undefined {
    const nowMs = this.now().getTime();
    if (nowMs >= entry.freshUntilMs) return "fresh_until passed";
    if (nowMs >= entry.expMs) return "exp passed";
    if (entry.activeUntilMs !== undefined && nowMs >= entry.activeUntilMs) return "expires_at passed";
    if (nowMs > entry.observedAtMs + this.opts.maxStaleSeconds * 1000) return "older than mission_max_stale_seconds";
    if (maxAgeSeconds !== undefined && !(nowMs <= entry.observedAtMs + maxAgeSeconds * 1000)) {
      return "older than maxAgeSeconds";
    }
    return undefined;
  }

  /**
   * One authenticated, bounded read over this resolver's one transport,
   * verified the same way whichever carried it.
   */
  private async read(missionId: string): Promise<CachedMission | UnresolvedMission> {
    const nonce = randomUUID();
    const signal = AbortSignal.timeout(this.opts.timeoutMs);
    const transport = this.opts.transport;
    const jws =
      transport.kind === "signed-get"
        ? await this.fetchSigned(transport, missionId, nonce, signal)
        : await this.fetchPosted(transport, missionId, nonce, signal);
    if (typeof jws !== "string") return jws;
    return this.verified(jws, missionId, nonce);
  }

  /** The held endpoint token, while it is within its own lifetime. */
  private heldToken(): string | undefined {
    const held = this.token;
    return held !== undefined && this.now().getTime() < held.untilMs ? held.value : undefined;
  }

  /**
   * @spec mission-base#management: an endpoint token for the record endpoint,
   * by the client credentials grant at the advertised token endpoint: the
   * record endpoint as `resource`, `mission:read` as `scope`, this PDP
   * authenticated by a fresh private-key JWT. A refusal of the client or its
   * grant is `unauthorized`; anything else that grants no Bearer token is
   * `unavailable`. Held for reuse only where `expires_in` bounds it.
   */
  private async obtainToken(
    transport: Extract<StatusTransport, { kind: "signed-get" }>,
    signal: AbortSignal,
  ): Promise<string | UnresolvedMission> {
    const assertion = await untilAborted(this.opts.client.assertion(), signal);
    const res = await this.http(transport.tokenEndpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        resource: transport.recordEndpoint,
        scope: RECORD_READ_SCOPE,
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: assertion,
      }).toString(),
      redirect: "manual",
      signal,
    });
    const text = await readCapped(res, MAX_TOKEN_RESPONSE_BYTES);
    if (text === undefined) return fail("unavailable", "token response oversized");
    let answer: unknown;
    try {
      answer = JSON.parse(text);
    } catch {
      answer = undefined;
    }
    if (res.status !== 200) {
      const error = isRecord(answer) ? answer.error : undefined;
      if ((res.status === 400 || res.status === 401) && typeof error === "string" && TOKEN_REFUSALS.has(error)) {
        return fail("unauthorized", `token ${error}`);
      }
      return fail("unavailable", `token status ${res.status}`);
    }
    if (
      !isRecord(answer) ||
      typeof answer.access_token !== "string" ||
      answer.access_token === "" ||
      typeof answer.token_type !== "string" ||
      answer.token_type.toLowerCase() !== "bearer"
    ) {
      return fail("unavailable", "token response grants no Bearer token");
    }
    const expiresIn = answer.expires_in;
    if (typeof expiresIn === "number" && Number.isFinite(expiresIn) && expiresIn > 0) {
      const margin = Math.min(TOKEN_REPLACE_MARGIN_SECONDS, expiresIn / 2);
      this.token = { value: answer.access_token, untilMs: this.now().getTime() + (expiresIn - margin) * 1000 };
    }
    return answer.access_token;
  }

  /**
   * @spec status#mission-status-request (W2 slice 4, D1447): the signed GET of
   * the Mission's record. A held token the endpoint refuses (401) is dropped
   * and replaced once within this read's deadline; every other failure, and a
   * second 401, is this read's answer. No failure here reaches another
   * transport.
   */
  private async fetchSigned(
    transport: Extract<StatusTransport, { kind: "signed-get" }>,
    missionId: string,
    nonce: string,
    signal: AbortSignal,
  ): Promise<string | UnresolvedMission> {
    const url = missionRecordUrl(transport.readEndpoint ?? transport.recordEndpoint, missionId);
    if (url === undefined) return fail("not_found", "identifier is not one record path segment");
    try {
      for (let attempt = 0; ; attempt += 1) {
        const held = attempt === 0 ? this.heldToken() : undefined;
        const token = held ?? (await this.obtainToken(transport, signal));
        if (typeof token !== "string") return token;
        const res = await this.http(url, {
          method: "GET",
          headers: {
            authorization: `Bearer ${token}`,
            accept: SIGNED_STATUS_MEDIA_TYPE,
            "mission-nonce": nonce,
            "mission-audience": this.opts.audience,
          },
          redirect: "manual",
          signal,
        });
        if (res.status === 200) {
          const jws = await readCapped(res, this.opts.maxResponseBytes);
          return jws === undefined ? fail("unavailable", "oversized") : jws;
        }
        await res.body?.cancel();
        if (res.status === 401) {
          if (this.token?.value === token) this.token = undefined;
          if (held !== undefined) continue;
          return fail("unauthorized", "status 401");
        }
        if (res.status === 403) return fail("unauthorized", "status 403");
        if (res.status === 404) return fail("not_found", "status 404");
        return fail("unavailable", `status ${res.status}`);
      }
    } catch {
      return fail("unavailable", signal.aborted ? "timeout" : "transport");
    }
  }

  /** The legacy Status POST, for an issuer that advertises only `mission_status_endpoint`. */
  private async fetchPosted(
    transport: Extract<StatusTransport, { kind: "status-post" }>,
    missionId: string,
    nonce: string,
    signal: AbortSignal,
  ): Promise<string | UnresolvedMission> {
    let jws: string | undefined;
    try {
      // @spec status#mission-status-request: the form body; the identifier a
      // PEP carried is a member value, so it cannot steer the request to
      // another path at the issuer.
      const body = new URLSearchParams({
        mission_id: missionId,
        audience: this.opts.audience,
        nonce,
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        // The one deadline covers signing too (#1492 review): a signer that
        // stalls past it fails the read `timeout`, and a signature that
        // arrives late is dropped, so it can never start a request.
        client_assertion: await untilAborted(this.opts.client.assertion(), signal),
      });
      const res = await this.http(transport.statusEndpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/mission-status-response+jwt" },
        body: body.toString(),
        redirect: "manual",
        signal,
      });
      if (res.status === 400) {
        // @spec status#mission-status-auth-failures: a refused client
        // authentication is a 400 `invalid_client`; any other 400 is no answer.
        const text = await readCapped(res, 4096);
        let error: unknown;
        try {
          error = text === undefined ? undefined : (JSON.parse(text) as { error?: unknown }).error;
        } catch {
          error = undefined;
        }
        if (error === "invalid_client") return fail("unauthorized", "invalid_client");
        return fail("unavailable", `status 400 ${String(error)}`);
      }
      if (res.status !== 200) {
        await res.body?.cancel();
        if (res.status === 401 || res.status === 403) return fail("unauthorized", `status ${res.status}`);
        if (res.status === 404) return fail("not_found", "status 404");
        return fail("unavailable", `status ${res.status}`);
      }
      jws = await readCapped(res, this.opts.maxResponseBytes);
    } catch {
      return fail("unavailable", signal.aborted ? "timeout" : "transport");
    }
    if (jws === undefined) return fail("unavailable", "oversized");
    return jws;
  }

  /** A response, from either transport, verified for this request and built into a held observation. */
  private async verified(jws: string, missionId: string, nonce: string): Promise<CachedMission | UnresolvedMission> {
    const now = this.now();
    const verified = await verifyMissionStatusResponse(
      jws,
      { missionId, issuer: this.opts.issuer, audience: this.opts.audience },
      this.opts.keys,
      now,
      this.toleranceSeconds,
    );
    if (verified === undefined) return fail("unverifiable", "signature or claims");
    const { payload, mission, freshUntilMs, expMs, activeUntilMs } = verified;
    // @spec status#mission-status-response consumer check 6 (#1407): the
    // response was signed for this client, not for another caller.
    if (payload.sub !== this.opts.client.clientId) return fail("unverifiable", "sub");
    // Consumer check 7: the response answers THIS request, never a replayed
    // earlier one.
    if (payload.nonce !== nonce) return fail("unverifiable", "nonce");
    // Check 9's other half: an observation dated in the future is not one the
    // issuer has made yet. `iat` is present and numeric: the verifier
    // requires it. Its age is the reliance bounds' question (`boundPassed`).
    const iatMs = (payload.iat as number) * 1000;
    if (iatMs - now.getTime() > this.toleranceSeconds * 1000) return fail("unverifiable", "iat");
    const view = viewOf(missionId, this.opts.issuer, mission, payload.authorization_details);
    if (typeof view === "string") return fail("unverifiable", view);
    const relianceBoundMs = Math.min(verified.relianceBoundMs, iatMs + this.opts.maxStaleSeconds * 1000);
    return {
      ok: true,
      view,
      observedAtMs: iatMs,
      freshUntilMs,
      relianceBoundMs,
      expMs,
      ...(activeUntilMs !== undefined ? { activeUntilMs } : {}),
    };
  }
}
