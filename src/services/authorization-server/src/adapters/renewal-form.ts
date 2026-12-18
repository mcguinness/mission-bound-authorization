/**
 * @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409): the
 * renewal form a Mission created through an authorization code, or the
 * device flow, receives from its client's registration when it is created.
 *
 * - `refresh` where the registration lets the authorization server issue the
 *   client refresh tokens.
 * - Otherwise `none`, with an ending authorization to the client for that Mission,
 *   where the client can exercise it: a confidential client registered for a
 *   creating grant, where the Mission Record endpoint is served. It obtains
 *   an endpoint token by the client credentials grant. No user can obtain a
 *   confidential client's credentials, so the authorization holds client-wide.
 * - Otherwise no form: the Mission request is refused before anything is
 *   created.
 *
 * This server defines no renewal grant, so it gives no Mission `grant` here,
 * although the base admits it on this path. The form is recorded with the
 * Mission and read from the record afterwards, never from a later
 * registration.
 */
import type { MissionRenewal } from "../kernel/renewal.js";
import { CONFIDENTIAL_AUTH_METHODS } from "./mission-record.js";

/** The grants that create a Mission through a direct approval. */
const CREATING_GRANT_TYPES = ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"];

/** A client registration as configured (oidc-provider's defaults where a member is absent). */
type Registration = Record<string, unknown>;

const grantTypesOf = (registration: Registration): unknown[] =>
  Array.isArray(registration.grant_types) ? registration.grant_types : ["authorization_code"];

/**
 * Whether the client of `registration` can exercise an ending authorization at the
 * Mission Record endpoint: a confidential client registered for a creating
 * grant, where the endpoint is served. The endpoint accepts bearer tokens
 * only, so a client whose every access token is sender-constrained cannot.
 */
export function canExerciseEndingAuthorization(registration: Registration, endpointServed: boolean): boolean {
  const method = registration.token_endpoint_auth_method ?? "client_secret_basic";
  return (
    endpointServed &&
    (CONFIDENTIAL_AUTH_METHODS as readonly unknown[]).includes(method) &&
    registration.dpop_bound_access_tokens !== true &&
    registration.tls_client_certificate_bound_access_tokens !== true &&
    grantTypesOf(registration).some((g) => CREATING_GRANT_TYPES.includes(String(g)))
  );
}

/** The renewal form a Mission of this client receives now, or undefined where the request is refused. */
export function renewalFor(registration: Registration | undefined, endpointServed: boolean): MissionRenewal | undefined {
  if (!registration || typeof registration.client_id !== "string") return undefined;
  if (grantTypesOf(registration).includes("refresh_token")) return { form: "refresh" };
  if (!canExerciseEndingAuthorization(registration, endpointServed)) return undefined;
  return { form: "none", ending: { client_id: registration.client_id } };
}

/**
 * Whether this configuration can give a Mission the `none` form: a client
 * registered for a creating grant that receives it. The ledger capability
 * `base.renewal-none` applies exactly where this holds.
 */
export function renewalNoneReachable(registrations: readonly Registration[], endpointServed: boolean): boolean {
  return registrations.some(
    (r) =>
      grantTypesOf(r).some((g) => CREATING_GRANT_TYPES.includes(String(g))) && renewalFor(r, endpointServed)?.form === "none",
  );
}
