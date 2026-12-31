/**
 * @spec authority-server#join-assertion-request, authority-server#mapping-contract (#1454)
 *
 * The pilot MAS's Join Assertion deployment: how it establishes an estate
 * credential and evaluates its join, for the reference authorization server's
 * Join Assertion endpoint. The MAS calls the estate; it never changes it.
 *
 * - Every acting token, JWT or opaque, is introspected first at the estate
 *   (RFC 7662) as the MAS's own introspection client
 *   (`join_assertion.introspection_client_id`), through the adapter the
 *   gateway uses (#1400): "Where the AS offers token introspection, the MAS
 *   introspects the token". An answer that the token is inactive refuses it,
 *   and nothing checks it locally after that. An estate that cannot be asked
 *   (no answer, a timeout, a redirect, any status but the one below, a
 *   malformed answer, metadata naming another issuer or a destination the
 *   MAS refuses, any other error) is `unavailable`, with no local fallback.
 * - The estate's own contract for a token type it does not introspect is an
 *   HTTP 400 whose JSON `error` is exactly `unsupported_token_type` (the
 *   reference estate answers so for its JWTs). RFC 7662 defines no such
 *   fallback; this is that estate's specific behavior, and only that exact
 *   400 answer counts. Then, the draft's other branch: the token is validated
 *   locally under RFC 9068, signed under a key the estate publishes at its
 *   metadata's `jwks_uri` (fetched when first needed, so the MAS may start
 *   before the estate), issued by the estate, `typ` `at+jwt` and unexpired.
 *   An opaque token fails that validation: nothing resolves it.
 * - Either way the token must be audienced to an enrolled enforcement scope.
 * - A digest-only request is refused: the estate resolves no token by digest.
 *
 * Defined for the owner's confirmation (#1454 review): introspection first,
 * and the estate's 400 `unsupported_token_type` as the one answer that is not
 * a refusal.
 * - The join is evaluated under the pilot's mapping contract, which supplies
 *   `mapping_version`: the subject and client the contract maps the token's
 *   to, against the Mission's own; a delegate under the contract's delegate
 *   policy, at its depth from this MAS's actor records.
 * - Those actor records are the one source of a delegate's standing (#1561):
 *   the endpoint's visibility set takes its recorded delegates from them, the
 *   join takes a delegate's depth from them, and the PEP carries no depth of
 *   its own beside an assertion. An operator records an edge at the MAS's
 *   operator console (`POST /missions/{id}/delegates`).
 */

import type { ActingToken, ActingTokenResult, JoinAssertionDeployment, JoinEvaluation } from "@mission/authorization-server";
import {
  type ActorRecords,
  type IntrospectedToken,
  IntrospectionTokenTypeUnsupportedError,
  IntrospectionUnavailableError,
  TokenIntrospector,
} from "@mission/mcp-payments";
import { credentialDestination, IssuerKeys, type IssuerKeysFetch } from "@mission/core";
import { ownValue } from "@mission/demo-data";
import { type JWTVerifyGetKey, jwtVerify } from "jose";
import type { MasPilotConfig } from "./config.js";
import { MappingContractCache } from "./mapping-contract.js";
import type { ScopeBindingLedger } from "./scope-binding-ledger.js";

export interface PilotJoinAssertionOptions {
  /** The MAS's introspection client secret at the estate, generated where the MAS is started. */
  introspectionSecret: string;
  /** This MAS's actor records: the delegates recorded as acting under a Mission. */
  actorRecords: ActorRecords;
  /** The scope binding ledger its mapping cache reads (#1847, #1866 review); the gateway's own. */
  scopeBindings: ScopeBindingLedger;
  /** Development only: also accept the estate's surfaces at `http` on a literal loopback host (D1478). */
  allowLoopbackHttp?: boolean;
  now?: () => Date;
}

type MissionRecordLike = Parameters<JoinAssertionDeployment["evaluateJoin"]>[1];

/** The pilot's Join Assertion deployment, for `config.join_assertion`. */
export function pilotJoinAssertions(config: MasPilotConfig, opts: PilotJoinAssertionOptions): JoinAssertionDeployment {
  const declared = config.join_assertion;
  if (!declared) throw new Error("the configuration declares no join_assertion");
  const now = opts.now ?? (() => new Date());
  const estate = config.estate.issuer;
  const scopes = new Set(config.separated_mas.enrollment.flatMap((p) => p.enforcement_scopes));
  const mapping = new MappingContractCache({ maxStaleSeconds: config.mapping_cache.max_stale_seconds, ledger: opts.scopeBindings, now });
  const installed = mapping.install(config.mapping_contract);
  if (!installed.ok) throw new Error(installed.reason);

  // The estate's published surfaces, read once it answers. @spec
  // authority-server#join-assertion-request (D1478 K1): the MAS sends its introspection credential and the acting token only to a
  // destination it accepts. The metadata comes from the configured estate's
  // metadata URL, with no redirect, and must name that estate as its issuer;
  // the `jwks_uri` and `introspection_endpoint` it names are then held to
  // `credentialDestination` (`https`, or `http` at a literal loopback host
  // where the deployment allows that, and no embedded credentials), and
  // neither the key retrieval nor the introspection call follows a redirect.
  const destination = { allowLoopbackHttp: opts.allowLoopbackHttp === true };
  const withoutRedirect: IssuerKeysFetch = (url, init) => fetch(url, { ...init, redirect: "error" });
  let published: Promise<{ keys: JWTVerifyGetKey; introspector: TokenIntrospector }> | undefined;
  const estateSurfaces = () => {
    published ??= Promise.resolve()
      .then(() =>
        fetch(credentialDestination(`${estate}/.well-known/openid-configuration`, "the estate's metadata URL", destination), {
          signal: AbortSignal.timeout(config.introspection.timeout_ms),
          redirect: "error",
        }),
      )
      .then((r) => r.json() as Promise<{ issuer?: unknown; jwks_uri?: unknown; introspection_endpoint?: unknown }>)
      .then((m) => {
        if (m.issuer !== estate) throw new Error(`the metadata at ${estate} names another issuer`);
        return {
          jwksUri: credentialDestination(m.jwks_uri, "the estate's jwks_uri", destination),
          introspectionEndpoint: credentialDestination(m.introspection_endpoint, "the estate's introspection_endpoint", destination),
        };
      })
      .then((m) => ({
        // @spec #831 C2b (D825): the configured estate kids only, never every kid the set holds.
        keys: new IssuerKeys({
          jwksUri: m.jwksUri,
          roles: { accessToken: { kids: config.estate.trusted_kids } },
          fetch: withoutRedirect,
        }).resolver("accessToken") as unknown as JWTVerifyGetKey,
        introspector: new TokenIntrospector(
          {
            endpoint: m.introspectionEndpoint,
            clientId: declared.introspection_client_id,
            clientSecret: opts.introspectionSecret,
            timeoutMs: config.introspection.timeout_ms,
            cacheMaxSeconds: config.introspection.cache_max_seconds,
            now,
          },
          estate,
        ),
      }))
      .catch((e: unknown) => {
        published = undefined;
        throw e;
      });
    return published;
  };

  const establishActingToken = async (form: { accessToken: string } | { tokenSha256: string }): Promise<ActingTokenResult> => {
    if (!("accessToken" in form)) return { ok: false, reason: "inactive" };
    let surfaces: Awaited<ReturnType<typeof estateSurfaces>>;
    try {
      surfaces = await estateSurfaces();
    } catch {
      return { ok: false, reason: "unavailable" };
    }
    try {
      let introspected: IntrospectedToken;
      try {
        introspected = await surfaces.introspector.introspect(form.accessToken);
      } catch (e) {
        // The one answer that is not a refusal: no introspection for this
        // token's type, so the token is validated locally.
        if (e instanceof IntrospectionTokenTypeUnsupportedError) return await validateLocally(form.accessToken, surfaces.keys);
        throw e;
      }
      if (!introspected.aud.some((a) => scopes.has(a))) return { ok: false, reason: "inactive" };
      return {
        ok: true,
        token: { issuer: estate, subject: introspected.sub, clientId: introspected.clientId, cnf: { jkt: introspected.cnfJkt }, exp: introspected.exp },
      };
    } catch (e) {
      return { ok: false, reason: e instanceof IntrospectionUnavailableError ? "unavailable" : "inactive" };
    }
  };

  /** RFC 9068 validation under the estate's published keys, where the estate offers no introspection for the token. */
  const validateLocally = async (accessToken: string, keys: JWTVerifyGetKey): Promise<ActingTokenResult> => {
    try {
      const { payload } = await jwtVerify(accessToken, keys, {
        issuer: estate,
        typ: "at+jwt",
        currentDate: now(),
        requiredClaims: ["exp", "sub", "client_id"],
      });
      const aud = typeof payload.aud === "string" ? [payload.aud] : (payload.aud ?? []);
      if (!aud.some((a) => scopes.has(a))) return { ok: false, reason: "inactive" };
      const jkt = (payload.cnf as { jkt?: unknown } | undefined)?.jkt;
      return {
        ok: true,
        token: {
          issuer: estate,
          subject: payload.sub as string,
          clientId: payload.client_id as string,
          ...(typeof jkt === "string" ? { cnf: { jkt } } : {}),
          exp: payload.exp as number,
        },
      };
    } catch {
      return { ok: false, reason: "inactive" };
    }
  };

  const evaluateJoin = (token: ActingToken, mission: MissionRecordLike): JoinEvaluation | undefined => {
    // A stale or missing snapshot resolves nothing, so no join is asserted.
    const contract = mapping.current();
    const at = now();
    const mapped = contract.resolveIdentity({
      subject: { iss: token.issuer, sub: token.subject },
      client: { iss: token.issuer, clientId: token.clientId },
      missionIssuer: mission.issuer,
      now: at,
    });
    if (!mapped || mapped.subject.iss !== mission.subject.iss || mapped.subject.sub !== mission.subject.sub) return undefined;
    const mappingVersion = `${contract.id}@${contract.version}`;
    if (mapped.clientId === mission.client_id) return { clientId: mapped.clientId, disposition: "client", mappingVersion };
    // @spec authority-server#mission-join rule 4 (#1884): the policy's own entry only.
    const delegates = contract.delegatePolicy?.delegates;
    const rule = delegates ? ownValue(delegates, mapped.clientId) : undefined;
    if (!rule) return undefined;
    const depth = opts.actorRecords.resolveDepth({ id: mission.id, issuer: mission.issuer }, mapped.clientId, mission.client_id);
    if (depth === undefined || (rule.maxDepth !== undefined && depth > rule.maxDepth)) return undefined;
    return { clientId: mapped.clientId, disposition: "delegate", depth, mappingVersion };
  };

  // @spec authority-server#join-assertion-request (#1561): the visibility
  // set's recorded delegates, from the same actor records the join's depth
  // comes from: a client those records place under the Mission, through a
  // chain that reaches the Mission's own client.
  const recordedDelegate = (mission: MissionRecordLike, clientId: string): boolean =>
    clientId !== mission.client_id &&
    opts.actorRecords.resolveDepth({ id: mission.id, issuer: mission.issuer }, clientId, mission.client_id) !== undefined;

  return { establishActingToken, evaluateJoin, recordedDelegate };
}
