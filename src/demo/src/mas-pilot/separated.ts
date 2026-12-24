/**
 * @spec authority-server#mission-join rules 2 and 7, authority-server#join-disclosure,
 * runtime#state-freshness, status#mission-status-caching (#818 slice 4b, D560)
 *
 * The separated MAS pilot: the same estate, gateway, mapping contract,
 * Resource policy, PEP and decision point as `composeMasPilot`, with no
 * Mission kernel at all. The MAS runs elsewhere (its own process,
 * `mas-process.ts`), and the pilot knows it only by its URL and the key its
 * PDP authenticates with.
 *
 * - The PDP resolves each referenced Mission through the MAS's signed
 *   Mission Status (`MissionStatusResolver`), configured from what the MAS
 *   publishes: its metadata (`issuer`, `jwks_uri`, `mission_status_supported`,
 *   `mission_record_endpoint`, `token_endpoint`,
 *   `mission_status_signing_alg_values_supported`,
 *   `mission_max_stale_seconds`) and its status-response key. It reads by the
 *   signed GET at the record endpoint only (W2 slice 4, D1447): a MAS whose
 *   metadata selects any other transport is refused at composition, and no
 *   failed read falls back. It is the client `separated_mas.pdp_client_id`,
 *   with an endpoint token (`mission:read`) it obtains by the client
 *   credentials grant, authenticating by private-key JWT. The state source is
 *   placed with the PDP (`separated_mas.state_source.placement`).
 * - Each decision reads within its action class's staleness window
 *   (`maxAgeSeconds`); a commit-phase decision reads the source now
 *   (`fresh: true`). The observation point is the response's signed `iat`,
 *   never the time of the fetch or of a cache hit, and the read's reliance
 *   bound (its signed `fresh_until`, `exp`, the advertised ceiling and, for
 *   `active`, the Mission's `expires_at`) caps the permit (`stateFreshUntil`).
 * - A read that establishes nothing leaves the PDP no state: it denies
 *   `stale_state` under `pdp` placement (authzen#pdp-request rule 1).
 * - The PEP awaits one read at the start of each enforcement
 *   (`viewSource`), from the same resolver; its synchronous reads then
 *   answer from that resolver's cache within its bounds (`peek`). The PDP's
 *   non-commit read answers from the same cache under its own window.
 * - The Authority Set is the audience-scoped Status response's effective set
 *   (rule 7), so an entry contained or discharged at the MAS is absent: the
 *   action it covered denies `out_of_authority`, where the in-process pilot,
 *   which reads the containment and discharge deltas, denies
 *   `authority_contained` or `authority_discharged`.
 */

import { readTopologyKeys, TOPOLOGY, trustedKids } from "@mission/demo-data";
import { CANONICAL_RESOURCE, joinAssertionClient, type JoinAssertionSource, type MissionReference, statusLoadedView, statusViewSource } from "@mission/mcp-payments";
import {
  acceptedJoinAssertionAlgorithms,
  type JoinAssertionPolicy,
  MissionStatusResolver,
  missionStatusIssuer,
  ownReadDecide,
  privateKeyJwtClient,
  relocatedReadEndpoint,
} from "@mission/pdp";
import { importJWK, type JWK } from "jose";
import { assembleMasPilot, type MasPilotOptions, type MasPilotParts, requireDeclaredMappingContract } from "./compose.js";
import { loadMasPilotConfig, type MasPilotConfig } from "./config.js";

export interface SeparatedMasPilotOptions extends MasPilotOptions {
  /**
   * Where the MAS serves, and the private key (a JWK with its `kid`) this PDP
   * authenticates with at its Mission Status endpoint, as the client
   * `separated_mas.pdp_client_id`; the MAS holds the public half.
   */
  mas: { url: string; pdpKey: JWK };
  /** The resolver's clock. Defaults to `now`. */
  resolverNow?: () => Date;
  /** Relocate the advertised record endpoint, the signed GET kept (a test points it at a proxy or a double). */
  recordEndpoint?: string;
  /** Interpose on the PEP's Join Assertion requests (a test substitutes or withholds what the MAS returns). */
  wrapAssertionSource?: (source: JoinAssertionSource) => JoinAssertionSource;
}

/** The separated pilot: everything `composeMasPilot` assembles, and no kernel. */
export interface SeparatedMasPilot extends MasPilotParts {
  resolver: MissionStatusResolver;
  /**
   * @spec #831 C2 (D825): reload the MAS Status kids this pilot trusts from
   * `topology.json` as it is now, while serving; effective at the next
   * verification.
   */
  reloadTrust(): void;
}

/**
 * The PDP's enforcement scope: its resolver's audience, the `Mission-Audience`
 * of each signed read, and the audience its record grant at the MAS lists.
 */
export const PDP_ENFORCEMENT_SCOPE = CANONICAL_RESOURCE;

/**
 * The PDP's own read for every decision and the PEP's one read per
 * enforcement, both over the resolver (`@mission/pdp`, `@mission/mcp-payments`,
 * #1101), re-exported where the pilot's tests read them.
 */
export { ownReadDecide } from "@mission/pdp";
export { statusViewSource } from "@mission/mcp-payments";

/** Assemble the separated pilot against a running MAS. `close()` releases what it opened; the MAS is the caller's. */
export async function composeSeparatedMasPilot(opts: SeparatedMasPilotOptions): Promise<SeparatedMasPilot> {
  const config: MasPilotConfig = opts.config ?? loadMasPilotConfig();
  requireDeclaredMappingContract(config);
  const source = config.separated_mas.state_source;
  const base = opts.mas.url.replace(/\/$/, "");
  // A launch's cancellation abandons these reads (#818 slice 5B review).
  const startup = opts.startup;
  const read = (url: string): Promise<unknown> => {
    const answer = fetch(url, { redirect: "error", ...(startup ? { signal: startup.signal } : {}) }).then((r) => r.json());
    return startup ? startup.step(answer) : answer;
  };
  const resolverNow = opts.resolverNow ?? opts.now;
  // Configured from what the MAS publishes, over HTTP (@spec
  // status#mission-status, #1724 D5): the configured Mission issuer's
  // metadata, read at the MAS's URL and refused unless it names that issuer;
  // the endpoint it advertises, never a path guessed from its URL (#1407);
  // and, @spec #831 C2, its Status keys held through its jwks_uri: the
  // trusted Status kids only, refreshed within the freshness the MAS
  // declares, so a Status key rotation is followed without a restart.
  // @spec status#historical-key-set (#831 B3, D901): where the validated
  // metadata advertises a historical key set, a key it lists never verifies a
  // Status response the pilot relies on now, though a cached jwks_uri still
  // carries it (`missionStatusIssuer` passes the set's URI to the keys).
  const statusIssuer = await missionStatusIssuer(config.mission_issuer, {
    read,
    location: base,
    kids: trustedKids(TOPOLOGY.keys.asStatus),
    algs: [TOPOLOGY.keys.asStatus.alg],
    ...(resolverNow ? { now: () => resolverNow().getTime() } : {}),
    // A development composition: its MAS listens on a loopback address (D1475).
    allowLoopbackHttp: true,
  });
  const metadata = statusIssuer.metadata as {
    issuer: string;
    mission_max_stale_seconds: number;
    mission_join_assertion_endpoint?: unknown;
    mission_status_signing_alg_values_supported?: unknown;
  };
  const { keys: statusKeys, trust: trustStatusKids } = statusIssuer;
  const pdpKey = opts.mas.pdpKey;
  if (typeof pdpKey.kid !== "string" || pdpKey.d === undefined) throw new Error("the PDP's key is not a private JWK with a kid");
  const client = privateKeyJwtClient({
    clientId: config.separated_mas.pdp_client_id,
    issuer: metadata.issuer,
    privateKey: (await importJWK(pdpKey, pdpKey.alg ?? "ES256")) as CryptoKey,
    kid: pdpKey.kid,
    ...(pdpKey.alg ? { alg: pdpKey.alg } : {}),
    ...((opts.resolverNow ?? opts.now) ? { now: (opts.resolverNow ?? opts.now) as () => Date } : {}),
  });
  // @spec authority-server#join-assertion-request, #join-assertion-pdp
  // (#1454): where the configuration declares a Join Assertion path, the PEP
  // requests assertions at the endpoint the MAS advertises, as the PDP's own
  // enrolled client (the pilot's PEP and PDP are one enforcement point), and
  // the PDP consumes them under the declared requirement.
  const declared = config.join_assertion;
  let joinAssertion: { policy: JoinAssertionPolicy; source: JoinAssertionSource } | undefined;
  if (declared) {
    const endpoint = metadata.mission_join_assertion_endpoint;
    if (typeof endpoint !== "string") throw new Error(`the MAS at ${base} advertises no mission_join_assertion_endpoint`);
    const listed = metadata.mission_status_signing_alg_values_supported;
    const advertised = Array.isArray(listed) ? listed.filter((a): a is string => typeof a === "string") : [];
    // The PDP's own policy: its declared allowlist intersected with what the
    // MAS advertises, never `none`. Nothing in common refuses to start.
    const algorithms = acceptedJoinAssertionAlgorithms(declared.pdp_algorithms, advertised);
    // The PEP's client assertion names the MAS's issuer identifier as its
    // sole `aud`, as at Mission Status (D685, D690); the client builds it.
    const caller = {
      clientId: config.separated_mas.pdp_client_id,
      privateKey: (await importJWK(pdpKey, pdpKey.alg ?? "ES256")) as CryptoKey,
      kid: pdpKey.kid,
      ...(pdpKey.alg ? { alg: pdpKey.alg } : {}),
      ...(resolverNow ? { now: resolverNow } : {}),
    };
    joinAssertion = {
      policy: {
        audience: config.separated_mas.pdp_client_id,
        keys: statusKeys,
        algorithms,
        required: declared.required,
        requiredActionClasses: new Set(declared.required_classes),
      },
      source: joinAssertionClient({
        endpoint,
        issuer: metadata.issuer,
        audience: config.separated_mas.pdp_client_id,
        caller,
        timeoutMs: source.timeout_ms,
        // A development composition: its MAS listens on a loopback address (D1478).
        allowLoopbackHttp: true,
      }),
    };
    if (opts.wrapAssertionSource) joinAssertion.source = opts.wrapAssertionSource(joinAssertion.source);
  }
  const resolver = new MissionStatusResolver({
    issuer: metadata.issuer,
    transport: opts.recordEndpoint === undefined ? statusIssuer.transport : relocatedReadEndpoint(statusIssuer.transport, opts.recordEndpoint),
    audience: PDP_ENFORCEMENT_SCOPE,
    keys: statusKeys,
    client,
    maxStaleSeconds: metadata.mission_max_stale_seconds,
    timeoutMs: source.timeout_ms,
    maxResponseBytes: source.max_response_bytes,
    ...(resolverNow ? { now: resolverNow } : {}),
    // A development composition: its MAS listens on a loopback address (D1478).
    allowLoopbackHttp: true,
  });
  const parts = await assembleMasPilot(opts, config, {
    missionIssuer: metadata.issuer,
    loadView: (ref: MissionReference) => {
      const read = resolver.peek(ref);
      return read ? statusLoadedView(read) : undefined;
    },
    viewSource: statusViewSource(resolver),
    stateSourcePlacement: source.placement,
    decide: (inner) => {
      if (!joinAssertion) return ownReadDecide(resolver)(inner);
      const policy = joinAssertion.policy;
      return ownReadDecide(resolver)((request, options) => inner(request, { ...options, joinAssertion: policy }));
    },
    ...(joinAssertion ? { assertionSource: joinAssertion.source } : {}),
  });
  return { ...parts, resolver, reloadTrust: () => trustStatusKids(trustedKids(readTopologyKeys().asStatus)) };
}
