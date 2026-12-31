/**
 * @spec mission-base#lineage, mission-base#lifecycle, mission-base#management
 * (#2095, D1409, D1411): the renewal form a Mission receives when it is
 * created, from its client's registration and the Mission Record policy.
 *
 * - `refresh` where the registration lets the authorization server issue the
 *   client refresh tokens.
 * - Otherwise `none`, recording a client-wide ending authorization for its
 *   client, only where the deployment states exclusive control for the client
 *   (`exclusiveControl` on its Mission Record policy entry: the client alone
 *   holds its credentials and may end the Missions of every resource owner it
 *   serves) and the client can already end its Missions at the Mission Record
 *   endpoint by a mechanism authorized for it: `mission:end` in that entry and
 *   the client credentials grant its own registration permits. Confidential
 *   client authentication alone establishes none of this, and neither the
 *   policy nor creating a Mission adds a grant type or a scope.
 * - Otherwise no form: this server issues no endpoint token to a client for a
 *   user, so it cannot exercise an ending authorization held only for the
 *   Mission's resource owner, and the Mission request is refused before
 *   anything is created.
 *
 * This server defines no renewal grant, so it gives no Mission the `grant`
 * form, on any path, although the base admits it. The form is recorded with
 * the Mission and read from the record afterwards, never from a later
 * registration or policy.
 */
import type { MissionRenewal, RenewalForm } from "../kernel/renewal.js";
import { CONFIDENTIAL_AUTH_METHODS, type RecordPolicy } from "./mission-record.js";

/** A client registration as configured (oidc-provider's defaults where a member is absent). */
type Registration = Record<string, unknown>;

const grantTypesOf = (registration: Registration): unknown[] =>
  Array.isArray(registration.grant_types) ? registration.grant_types : ["authorization_code"];

/**
 * Whether the client of `registration` can end its own Missions at the Mission
 * Record endpoint under an explicit client-wide policy: its Mission Record
 * policy entry states exclusive control and grants `mission:end`, it is
 * confidential, its own registration permits the client credentials grant
 * that obtains the endpoint token, and not every access token of it is
 * sender-constrained, since the endpoint accepts bearer tokens only.
 */
export function endsOwnMissions(registration: Registration | undefined, policy: RecordPolicy | undefined): boolean {
  if (!registration || typeof registration.client_id !== "string" || !policy) return false;
  return (
    policy.clients.some(
      (entry) => entry.id === registration.client_id && entry.exclusiveControl === true && entry.scopes.includes("mission:end"),
    ) &&
    (CONFIDENTIAL_AUTH_METHODS as readonly unknown[]).includes(registration.token_endpoint_auth_method) &&
    grantTypesOf(registration).includes("client_credentials") &&
    registration.dpop_bound_access_tokens !== true &&
    registration.tls_client_certificate_bound_access_tokens !== true
  );
}

/** The `none` form with the ending authorization built for this client alone, or undefined. */
function noneFor(registration: Registration | undefined, policy: RecordPolicy | undefined): MissionRenewal | undefined {
  if (!registration || typeof registration.client_id !== "string" || !endsOwnMissions(registration, policy)) return undefined;
  return { form: "none", ending: { client_id: registration.client_id, breadth: "client-wide" } };
}

/**
 * The renewal form a Mission of this client receives now, or undefined where
 * it can receive none and the creation is refused.
 *
 * @spec mission-base#creation-paths (#2095, D1411, D1413): each form only
 * under that form's own authorization, decided for this Mission's client.
 * `predecessor` is the form of the Mission a successor replaces (an Expansion
 * or drawdown successor, a carryover replacement), absent for every other
 * creation; a child and a template instance are no successors and are
 * decided for their own clients, as every other creation is.
 *
 * - `refresh` only where the registration lets this server issue the client
 *   refresh tokens (RFC 9700 Section 4.14.2), so `refresh` -> `refresh`
 *   holds only under the client's current eligibility. After a predecessor
 *   that was not `refresh`, `refresh` needs an authorization the path
 *   establishes independently for it, and no path here establishes one: this
 *   server never upgrades a `none` predecessor, whose successor is `none`
 *   where its client can end it and is refused otherwise.
 * - `none` only where the client can end the Mission ({@link noneFor}),
 *   after either predecessor form.
 * - This server has no `grant` form: it defines no renewal grant and records
 *   no renewal authorization for one, so no path decides `grant` and no
 *   transition to or from `grant` arises.
 *
 * No form, and no ending authorization, is copied from the predecessor.
 */
export function renewalFor(
  registration: Registration | undefined,
  policy: RecordPolicy | undefined,
  predecessor?: RenewalForm,
): MissionRenewal | undefined {
  if (!registration || typeof registration.client_id !== "string") return undefined;
  if (predecessor !== undefined && predecessor !== "refresh") return noneFor(registration, policy);
  if (grantTypesOf(registration).includes("refresh_token")) return { form: "refresh" };
  return noneFor(registration, policy);
}

/**
 * The renewal form a Mission of `clientId` receives now under these
 * registrations and this policy: the one decision every creation path, the
 * request checks and the advertisement read.
 */
export function renewalResolver(
  registrations: readonly Registration[],
  policy: RecordPolicy | undefined,
): (clientId: string, predecessor?: RenewalForm) => MissionRenewal | undefined {
  return (clientId, predecessor) =>
    renewalFor(
      registrations.find((r) => r.client_id === clientId),
      policy,
      predecessor,
    );
}

/**
 * Whether this configuration can give a Mission the `none` form: a registered
 * client issued no refresh tokens that ends its own Missions under the policy.
 * The ledger capability `base.renewal-none` applies exactly where this holds.
 */
export function renewalNoneReachable(registrations: readonly Registration[], policy: RecordPolicy | undefined): boolean {
  return registrations.some((r) => renewalFor(r, policy)?.form === "none");
}
