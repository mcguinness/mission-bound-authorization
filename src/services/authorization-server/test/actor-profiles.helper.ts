/**
 * Test support (NOT a spec file): build an AS-asserted actor-type registry.
 *
 * Under the shared actor-eligibility matcher (@spec
 * oauth-mission#per-entry-enforcement / child-delegation#fanout) a
 * `{ "sub_profile": ... }` matcher is satisfied ONLY against the profile the AS
 * asserts for an actor's `sub` (never a request-supplied claim), and an actor
 * with no asserted class is denied by such a matcher. These suites create
 * children / delegates whose subs are test fixtures, not the reference
 * deployment's shipped agents, so each suite declares its OWN asserted registry
 * and passes it as `actorProfiles` to the kernel / AS. A sub NOT listed here is
 * correctly (self-asserted-safe) denied.
 */

/** Assert every given actor `sub` as the `ai_agent` class. */
export function aiAgents(...subs: string[]): Record<string, string> {
  return Object.fromEntries(subs.map((s) => [s, "ai_agent"]));
}

/**
 * @spec mission-base#creation-paths, mission-base#lineage (#2095, D1411): the
 * client registrations of test actors that a Child Mission, a carryover
 * replacement or a template instance is created for. The authorization server
 * gives a Mission a renewal form only for a registered client it issues
 * refresh tokens, or one the Mission Record policy lets end its own Missions,
 * so a suite that creates Missions for its own actors registers them:
 * confidential, issued refresh tokens, and able to redeem a child grant.
 */
export function actorClients(...subs: string[]): Record<string, unknown>[] {
  return subs.map((sub) => ({
    client_id: sub,
    client_secret: `${sub}-test-secret-0123456789abcdef0123456789`,
    grant_types: ["urn:ietf:params:oauth:grant-type:jwt-bearer", "refresh_token"],
    response_types: [],
    redirect_uris: [],
    token_endpoint_auth_method: "client_secret_basic",
  }));
}
