/**
 * Deployment capability controls for the reference AS assembly.
 *
 * The issuance profile itself (PAR, the authorization code with PKCE,
 * DPoP-bound JWT access tokens, refresh, scope projection, the approval
 * interaction, and the `authorization_details` types metadata) is always on
 * and is not listed here. Each capability below is a surface a deployment may
 * leave out, the OAuth binding's optional Introspection capability and the
 * companion surfaces among them (#2018). An assembly built with no capability
 * set enables every one of them except the opt-in ones
 * ({@link OPT_IN_PROVIDER_CAPABILITIES}), which is the full reference provider.
 *
 * A disabled capability refuses with the standard error its path already uses
 * when it is not configured: an unregistered grant type answers
 * `unsupported_grant_type`, a disabled token-exchange profile or lifecycle
 * operation answers `invalid_request`, an unconfigured endpoint answers 501
 * `temporarily_unavailable`, and an absent route answers 404.
 */
export type ProviderCapability =
  /**
   * @spec mission-base#exchange (Stage 3 W1a RC6, D1424): the same-Mission
   * Token Exchange alone, the base's narrowing exchange of a Mission-bound
   * access token for an access token under the same Mission. It registers
   * the exchange grant and selects no other operation: every exchange token
   * type a profile defines stays behind that profile's own capability
   * ({@link EXCHANGE_TOKEN_TYPE_CAPABILITIES}). Opt-in: off unless a set
   * names it. The full reference provider serves the narrowing exchange
   * through its profiles, which register the same grant.
   */
  | "token-exchange"
  /**
   * @spec mission#delegation, mission#designation (#869, D449): same-Mission
   * delegation by designation, the core's optional Delegation capability
   * (ledger `core.delegation`). Opt-in: off unless a set names it.
   */
  | "delegation"
  /** Child creation (exchange to a JWT grant) and the child's RFC 7523 jwt-bearer redemption. */
  | "child-delegation"
  /** ICA subject token to a continuation ID-JAG (cross-domain projection). */
  | "continuation"
  /** Cross-organization chain exchange (Chain Presentation subject token). */
  | "cross-org"
  /** Expansion exchange (exchange to a Mission access token). */
  | "expansion"
  /** The AROP deferred grant (DTR). */
  | "deferred"
  /** Mission Templates: the dispatch grant and the template admin routes. */
  | "templates"
  /** The lifecycle `contain` operation and protected-event ingestion. */
  | "containment"
  /** The lifecycle `discharge` operation. */
  | "discharge"
  /** The lifecycle `suspend`, `resume` and `complete` operations. */
  | "lifecycle-extended"
  /** The signed Mission Status operation: the signed read at the Mission Record endpoint, where the record policy serves it. */
  | "status"
  /** The Mission Status List fetch (`GET /statuslist/{id}`). */
  | "status-list"
  /** The transaction authorization endpoint. */
  | "transaction-authorization"
  /** The dev-only ordinary-token route. */
  | "dev-token"
  /** OIDC: `openid` and the OIDC scope values, userinfo, and RP-initiated logout. */
  | "oidc"
  /** RFC 7009 token revocation. */
  | "token-revocation"
  /**
   * @spec mission#introspection, mission#optional-capabilities (#2018): the
   * OAuth binding's optional Introspection capability, the RFC 7662
   * `/introspect` route and its `introspection_endpoint` and
   * `introspection_endpoint_auth_methods_supported` metadata. Off, the route
   * is not served (404), neither member is advertised, and construction
   * refuses a configured introspection principal.
   */
  | "introspection"
  /**
   * @spec status#revocation-enforcement-classes, status#conformance (#2018):
   * Mission Status's Revocation propagation extension, which owns the
   * `mission_max_stale_seconds` metadata member. Off, the member is not
   * advertised.
   */
  | "revocation-propagation"
  /**
   * @spec derivation-limits#conformance, mission#submission-via-par (#2018):
   * Mission Derivation Limits. Off, intake refuses a `requested_derivation_limit`
   * Intent member `invalid_request` as a member no implemented profile
   * defines, no Mission establishes a `derivation_limit`, and no approval or
   * consent page renders a derivation limit. Construction refuses a
   * deployment policy that sets `derivation_limit_ceiling`.
   *
   * Turning it off is not permission to remove an earlier commitment. A
   * Mission created while it was on keeps its own `derivation_limit`, still
   * enforced. A finite per-Mission maximum a standing consent committed (a
   * Child Delegation entry's figure, a Mission Template's Dispatch Policy)
   * stays in force, and only a fresh human approval replaces it, so a Child
   * Mission or a dispatched instance created under one is refused
   * (`policy_denied`, `dispatch_policy_changed`) rather than created with no
   * limit. A consent guaranteeing no finite maximum still creates.
   */
  | "derivation-limits"
  /**
   * @spec device-authorization (#1202): Mission Intent carriage at the RFC
   * 8628 device authorization endpoint. Opt-in (D412): off unless a set
   * names it.
   */
  | "device-authorization"
  /**
   * @spec deferred-approval (#1185): Deferred Mission Approval, the
   * `completion_mode=deferred` creation path with its `mdfr_` poll,
   * cancellation by revocation, and `governed_policy` completion. Opt-in:
   * off unless a set names it, and it needs the RFC 7009 endpoint served
   * (`capabilityServed(opts, "token-revocation")`), which the Mission Record
   * policy serves without the configured capability (D1460).
   */
  | "deferred-approval"
  /**
   * @spec mission-template#prohibited-classes (#813, D814, D830): the one
   * standing-payment dispatch workflow, where a human-consented Mission
   * Template dispatches `payments:payment.execute` unattended and only that
   * operation's `irreversible_action` predicate is waived. Opt-in: off unless
   * a set names it, and it needs `templates`. Only the shared demo
   * composition with the AS names it.
   */
  | "standing-payment-dispatch";

/** Every capability an absent set enables, in declaration order. */
export const ALL_PROVIDER_CAPABILITIES: readonly ProviderCapability[] = [
  "child-delegation",
  "continuation",
  "cross-org",
  "expansion",
  "deferred",
  "templates",
  "containment",
  "discharge",
  "lifecycle-extended",
  "status",
  "status-list",
  "transaction-authorization",
  "dev-token",
  "oidc",
  "token-revocation",
  "introspection",
  "revocation-propagation",
  "derivation-limits",
];

/**
 * The token-exchange capabilities; the exchange grant is registered when any
 * is on. The narrowing exchange (the base's same-Mission exchange, ledger
 * `core.self-exchange`) is served wherever the exchange grant is registered:
 * `token-exchange` selects it alone, and every profile that needs the grant
 * serves it beside its own operation.
 */
export const TOKEN_EXCHANGE_CAPABILITIES: readonly ProviderCapability[] = [
  // @spec mission-base#exchange (Stage 3 W1a RC6): the narrowing exchange alone.
  "token-exchange",
  "child-delegation",
  "continuation",
  "cross-org",
  "expansion",
  // @spec mission-template#dispatch-handoff: the handoff exchange.
  "templates",
  // @spec mission#delegation: designation and its redemption (opt-in).
  "delegation",
];

/**
 * @spec mission-base#exchange-types (Stage 3 W1a RC6, D1424): the
 * capabilities that define a token type for the subject token or the issued
 * token of an exchange under a Mission: the designation (delegation), the
 * Dispatch Handoff grant (templates), the child's JWT authorization grant
 * (child-delegation), the Identity Continuation Assertion and its ID-JAG
 * (continuation), and the Chain Presentation (cross-org). Each such type is
 * selected only where its capability is on; `token-exchange` alone defines
 * none, so an exchange there issues and takes only access tokens. A
 * configuration enabling any of these offers an exchange of a type another
 * specification defines, to which every rule of the base's exchange applies.
 */
export const EXCHANGE_TOKEN_TYPE_CAPABILITIES: readonly ProviderCapability[] = [
  "delegation",
  "templates",
  "child-delegation",
  "continuation",
  "cross-org",
];

/**
 * @spec intent#other-paths, intent#metadata (#2095): the capabilities that
 * add a creation path accepting a Submission envelope directly, outside the
 * authorization request: template dispatch, standing-payment dispatch, child
 * creation, Expansion, device authorization and Deferred Mission Approval.
 * Mission Intent requires the same processing order, ceilings,
 * presentation, recording and confirmation rules on each such path, which
 * this server does not witness, so it advertises `mission_intent_supported`
 * only where none of them is enabled.
 */
export const INTENT_DIRECT_SUBMISSION_CAPABILITIES: readonly ProviderCapability[] = [
  "templates",
  "standing-payment-dispatch",
  "child-delegation",
  "expansion",
  "device-authorization",
  "deferred-approval",
];

/**
 * @spec approval-ceremony#metadata (#2095): the capabilities that add a
 * creation path other than the authorization-code approval: template
 * dispatch, standing-payment dispatch, child creation and carryover,
 * Expansion with Progressive drawdown, device authorization, and Deferred
 * Mission Approval with governed-policy completion. The Approval Ceremony's
 * recording, presentation and approval-leg rules are witnessed on the
 * authorization-code approval only, so this server advertises
 * `mission_approval_ceremony_supported` only where none of them is enabled.
 */
export const APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES: readonly ProviderCapability[] = [
  "templates",
  "standing-payment-dispatch",
  "child-delegation",
  "expansion",
  "device-authorization",
  "deferred-approval",
];

/**
 * @spec mission-base#metadata (#2095, D1415): the capabilities beside which
 * this server advertises the Mission members its configuration implements:
 * `mission_supported` where it accepts a base-only Mission request, and each
 * layer's and the Binding Profile's own member where it implements that
 * document, because the base's requirements they bring into play are
 * verified there. Introspection: the
 * core's caller authentication, authorization and minimization rows are
 * tested, and no Mission-bound access token is opaque. Revocation
 * propagation: a Mission Status metadata member. Derivation limits: an
 * Intent member and the derivation counts. Every other capability adds a
 * creation path or brings in base requirements this server does not yet
 * witness (an exchange token type another specification defines, grants
 * for another client, refusals under a
 * registered state, cross-domain projection, issuance-grant integration, a
 * further disclosure or management surface), so it withholds every Mission
 * member. The list widens one capability at a time, as its rows are
 * verified. Token Exchange alone (Stage 3 W1a RC6, D1424): the base's
 * exchange rows on the narrowing exchange, its holder rules, its step order
 * and its response, are tested; it defines no other exchange token type and
 * no grant for another client. It is verified for the base alone
 * ({@link MISSION_BASE_ONLY_VERIFIED_CAPABILITIES}).
 */
export const MISSION_BASE_VERIFIED_CAPABILITIES: readonly ProviderCapability[] = [
  "introspection",
  "revocation-propagation",
  "derivation-limits",
  "token-exchange",
];

/**
 * @spec mission-base#metadata (Stage 3 W1a RC6, D1424): the capabilities of
 * {@link MISSION_BASE_VERIFIED_CAPABILITIES} verified for the base alone.
 * Beside one, `mission_supported` is advertised where the configuration
 * accepts a base-only Mission request, and every layer member, and with them
 * the Binding Profile's, is withheld: the rows each layer brings to that
 * surface are not verified on this configuration. Token Exchange: Mission
 * Intent's audience bound at the exchange, and each layer's rules for the
 * token an exchange issues.
 */
export const MISSION_BASE_ONLY_VERIFIED_CAPABILITIES: readonly ProviderCapability[] = ["token-exchange"];

/**
 * The capabilities no default enables (D412: nothing default-on): each is on
 * only where a capability set names it. Device authorization is experimental;
 * delegation is the core's optional Delegation capability, which neither
 * baseline elects (D415, D449); Deferred Mission Approval is an optional
 * companion tracking an early substrate; standing-payment dispatch is on only
 * in the shared demo composition with the AS (D830); Token Exchange alone is
 * the base's optional exchange, which a base-only configuration names (D1424).
 */
export const OPT_IN_PROVIDER_CAPABILITIES: readonly ProviderCapability[] = [
  "token-exchange",
  "device-authorization",
  "delegation",
  "deferred-approval",
  "standing-payment-dispatch",
];

/** Whether `capability` itself is enabled: named in the set, or on by default. */
function namedOrDefault(
  opts: { capabilities?: ReadonlySet<ProviderCapability> | undefined },
  capability: ProviderCapability,
): boolean {
  if (OPT_IN_PROVIDER_CAPABILITIES.includes(capability)) return opts.capabilities?.has(capability) === true;
  return opts.capabilities === undefined || opts.capabilities.has(capability);
}

/**
 * Whether `capability` is configured: named in the set, or on by default. An
 * absent set enables everything but the opt-in capabilities (the full
 * reference provider). What the server serves can differ; that is
 * {@link capabilityServed}.
 *
 * @spec mission-base#exchange (Stage 3 W1a, D1429): Token Exchange alone is
 * effectively enabled wherever any capability registers the exchange grant,
 * since every one of them serves the same-Mission exchange beside its own
 * operation. The reverse does not hold: Token Exchange alone enables no
 * profile, while delegation and each profile defining an exchange token type
 * imply the same-Mission exchange. That dependency is a limit of this
 * reference, revisited with the routing table in W3.
 */
export function capabilityEnabled(
  opts: { capabilities?: ReadonlySet<ProviderCapability> | undefined },
  capability: ProviderCapability,
): boolean {
  if (capability === "token-exchange") return TOKEN_EXCHANGE_CAPABILITIES.some((c) => namedOrDefault(opts, c));
  return namedOrDefault(opts, capability);
}

/**
 * @spec mission-base#lifecycle, status#as-metadata (W2, D1458 (4), D1460
 * T-F2): whether the surface of `capability` is served, which the provider
 * mounts and advertises from this function and the assembly reports beside
 * the configured set ({@link capabilityEnabled}). They differ in five places.
 * RFC 7009 token revocation is served wherever the Mission Record policy is,
 * configured or not, since the base requires the authorization server to
 * accept a lineage's refresh token for revocation (D1452). The signed Mission
 * Status read is served only at the Mission Record endpoint, so a configured
 * `status` serves it only beside the policy. The transaction authorization
 * endpoint, the dev ordinary-token route and the cross-organization chain
 * exchange are served only where their configuration is supplied. Every
 * other capability is served where it is configured, given the stores and
 * keys its handler needs, which `buildAuthorizationServer` supplies; an
 * assembly that omits one serves that surface refusing every request, and
 * this report does not detect it. Authorization is not reported: the
 * Lifecycle endpoint is served without `lifecycleClientGrants`, and then
 * admits no registered client.
 */
export function capabilityServed(
  opts: {
    capabilities?: ReadonlySet<ProviderCapability> | undefined;
    missionRecords?: unknown;
    txnAuthorization?: unknown;
    devOrdinaryIssuance?: unknown;
    crossOrg?: unknown;
  },
  capability: ProviderCapability,
): boolean {
  switch (capability) {
    case "token-revocation":
      return opts.missionRecords !== undefined || capabilityEnabled(opts, capability);
    case "status":
      return opts.missionRecords !== undefined && capabilityEnabled(opts, capability);
    case "transaction-authorization":
      return opts.txnAuthorization !== undefined && capabilityEnabled(opts, capability);
    case "dev-token":
      return opts.devOrdinaryIssuance !== undefined && capabilityEnabled(opts, capability);
    case "cross-org":
      return opts.crossOrg !== undefined && capabilityEnabled(opts, capability);
    default:
      return capabilityEnabled(opts, capability);
  }
}

/** The capabilities whose surfaces are served ({@link capabilityServed}). */
export function servedCapabilities(opts: Parameters<typeof capabilityServed>[0]): ReadonlySet<ProviderCapability> {
  return new Set([...ALL_PROVIDER_CAPABILITIES, ...OPT_IN_PROVIDER_CAPABILITIES].filter((c) => capabilityServed(opts, c)));
}
