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
  /** The lifecycle `revoke` operation. */
  | "lifecycle-revoke"
  /** The lifecycle `suspend`, `resume` and `complete` operations. */
  | "lifecycle-extended"
  /** The signed Mission Status operation: the advertised `POST /mission/status` and the development `GET /missions/{id}/status`. */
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
   * off unless a set names it, and it needs `token-revocation`.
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
  "lifecycle-revoke",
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
 * The token-exchange profiles; the exchange grant is registered when any is on.
 * Self-exchange (ledger `core.self-exchange`) has no capability of its own: it
 * is served wherever the exchange grant is registered.
 */
export const TOKEN_EXCHANGE_CAPABILITIES: readonly ProviderCapability[] = [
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
 * witness (Token Exchange, grants for another client, refusals under a
 * registered state, cross-domain projection, issuance-grant integration, a
 * further disclosure or management surface), so it withholds every Mission
 * member. The list widens one capability at a time, as its rows are
 * verified.
 */
export const MISSION_BASE_VERIFIED_CAPABILITIES: readonly ProviderCapability[] = [
  "introspection",
  "revocation-propagation",
  "derivation-limits",
];

/**
 * The capabilities no default enables (D412: nothing default-on): each is on
 * only where a capability set names it. Device authorization is experimental;
 * delegation is the core's optional Delegation capability, which neither
 * baseline elects (D415, D449); Deferred Mission Approval is an optional
 * companion tracking an early substrate; standing-payment dispatch is on only
 * in the shared demo composition with the AS (D830).
 */
export const OPT_IN_PROVIDER_CAPABILITIES: readonly ProviderCapability[] = [
  "device-authorization",
  "delegation",
  "deferred-approval",
  "standing-payment-dispatch",
];

/**
 * Whether `capability` is enabled. An absent set enables everything but the
 * opt-in capabilities (the full reference provider).
 */
export function capabilityEnabled(
  opts: { capabilities?: ReadonlySet<ProviderCapability> | undefined },
  capability: ProviderCapability,
): boolean {
  if (OPT_IN_PROVIDER_CAPABILITIES.includes(capability)) return opts.capabilities?.has(capability) === true;
  return opts.capabilities === undefined || opts.capabilities.has(capability);
}
