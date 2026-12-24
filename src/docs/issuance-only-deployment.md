# Issuance-only reference deployment

A proposed reference deployment of the issuance-only floor (#873): the
reference Mission-aware Authorization Server and the `plain-rs` Resource
Server, which has no Mission-specific code, in two configurations: JWT
validation alone, and JWT validation plus per-request introspection. There is
no separate Mission runtime PEP or PDP; ordinary Resource Server credential
validation and authorization still apply. Every behavioral statement below is
true of the reference implementation at this revision and cites the function
or the exact test (`describe > it`) that shows it. A path with no witnessing
test says "no test yet". §10 records #873's final acceptance, under D408. §7
shows how to run both configurations.

## 1. Scope and claims

What the deployment is:

- **The AS changes; Resource Servers need not.** The Authorization Server
  takes Mission intake, derivation, approval, the Mission Record, and
  state-gated issuance. A Resource Server either consumes
  `authorization_details` or authorizes on `scope` alone.
- **Scope-only Resource Servers get a safe projection or no token.** A
  `scope`-only Resource Server receives only a `scope` projection the AS proved
  safe, or no token.
- **Existing scopes request the authority.** A client that already requests
  `reports.read` keeps requesting it. With no `authorization_details`, the AS
  keys its configured mapping on the requested `scope` values of the
  `scope`-only target (`requestedScopeEntries`, reading the same
  `config/scope-projection.json` table the projection reads). The Mission then
  approves only the entry each value stands for, and the token carries the same
  value. Without a requested `scope`, the Intent's `target_resources` selects
  the target's whole ceiling. Test: `configured-mapping mode keyed on a
  requested scope (@spec mission#derivation-modes,
  resource-access#scope-projection) > an Intent-only request naming
  reports.read approves only the entry that value stands for, commits no
  proposal, and its token carries that value`.
- **Revocation cutoff.** Revocation stops new issuance at the issuance gate.
  Outstanding tokens run to their own `exp` plus the Resource Server's clock
  tolerance, or to the next request at a Resource Server that introspects. A
  check completed before a revocation does not cancel admitted work. An
  issuance whose Mission is revoked before the AS releases its token is
  refused at release; one released first completes, and its token runs as
  above (§4, Issuance failure and revocation boundaries).
- **One adopted operation.** The demonstrated path is `reports.read` at
  `plain-rs`. `reports.write` is in the mapping and the ceiling so that the
  negative vectors have a value to refuse; it is not an adopted operation of
  this deployment, and adopting it would need its own classification and test
  (§2).

What it is not:

- It is not a runtime profile: there is no per-action check within a token
  lifetime.
- It claims nothing for the high-consequence classes.
- It has no parameter binding and emits no per-action evidence. Its evidence
  is the AS's issuance records.

Where it sits in the drafts:

- `draft-mcguinness-mission-architecture.md`:
  - § The Issuance-Only Deployment (`{#issuance-only}`), after § Entry Ramps
    by Estate (`{#entry-ramps}`);
  - the Baseline Issuance level (§ The Four Levels,
    `{#assurance-level-definitions}`, under § Mission Assurance Levels);
  - § Assurance Claims (`{#assurance-claims-axis}`);
  - § The Mission Deployment Profile (`{#deployment-profile}`), and its
    issuance-only example shape (§ Deployment Profile Example Shapes,
    `{#deployment-profile-examples}`), which §5 fills.
- `draft-mcguinness-oauth-mission.md`:
  - § Issuance Scope and Runtime Enforcement (`{#runtime-boundary}`), what
    the OAuth binding does not do;
  - § Scope Projection (`{#scope-projection}`), how a `scope`-only target is
    served.
- #253: the AS-native reference deployment is this floor plus the runtime
  overlay (`draft-mcguinness-mission-runtime.md`) on the high-consequence
  classes.

## 2. Topology and trust assumptions

**One issuer, one trust domain.** The reference AS
(`services/authorization-server`, `src/server.ts`) listens on `AS_PORT`
(default 4400) with issuer `AS_ISSUER` (default `http://localhost:4400`). The
demo stack with the auth server uses the same `http://localhost:{asPort}`
issuer (`demo/src/stack.ts`); `config/topology.json` `issuers.as`
(`https://as.demo`) names only the in-process surfaces that run without it. It
signs every Mission-bound access token as an RFC 9068 `at+jwt` with the
`as-token` key (`RS256`, `config/topology.json` `keys.asToken`) and publishes
its keys at `{issuer}/jwks`.

**The deployment's Resource Server.** `plain-rs` (`http://localhost:4410/api`;
mapping mode `scope_only`, `mission_aware: false`, version `2026-09-29.2` in
`config/scope-projection.json`) has zero Mission code. It performs RFC 9068
validation, verifies DPoP when `cnf.jkt` is present, refuses a `cnf` other
than a well-formed `jkt`, and authorizes on `scope` alone
(`services/plain-rs/src/index.ts`;
`` plain-rs carries zero Mission code > no source file under src/ contains `mission` or `authorization_details` (case-insensitive) ``).

**Related compositions, not part of this deployment.**

- `mcp-payments` (`http://localhost:4403/mcp`; `authorization_details`,
  `mission_aware: true`) is the runtime composition. Every tool call, reads
  included, runs `pep.enforce`, obtains a PDP decision, and verifies the
  permit before it proceeds (`services/mcp-payments/src/server.ts`). It
  belongs to #253's AS-native deployment: this floor plus the runtime overlay.
  The AS-side tests below use its audience to exercise the AS's behavior
  toward an `authorization_details` target. They claim nothing about payments
  as an issuance-only Resource Server.
- `mcp-saas` (`http://localhost:4406/mcp`; `authorization_details`,
  `mission_aware: false`) enforces from the token alone. As shipped, it
  accepts tokens from the RAS issuer (`deps.rasIssuer`), not from this AS;
  running it against this AS is a configuration change with no test yet.
- The mapping also classifies `http://localhost:4499/mcp` (hrFiles) as
  `authorization_details`, `mission_aware: false`. No Resource Server for it
  exists in this repository.

No token-only `authorization_details`-consuming Resource Server is part of
this deployment.

The `plain-rs` operations are `GET /api/reports` (needs `reports.read`) and
`POST /api/reports` (needs `reports.write`) (`OPERATIONS`). Its mapping values
stand for `reports:report.read` and `reports:report.write`, exact match, with
no mandatory controls. The shipped ceiling gives the plain RS one
constraints-free entry with those two actions and no delegation policy
(`config/policy.json`).

**Introspection (optional).** RFC 7662 at `{issuer}/introspect`, with HTTP
Basic principals from `config/introspection.json`; the plain RS's is
`rs-plain`, authorized for its audience. `plain-rs` in introspection mode calls
it on every request and honors only `active` (`introspectActive`). The call
authenticates with client_secret_basic. Each request makes a fresh POST, and
no result is cached. Each call is bounded by `introspection.timeoutMs`
(default 2000 ms, `DEFAULT_INTROSPECTION_TIMEOUT_MS`;
`PLAIN_RS_INTROSPECTION_TIMEOUT_MS` in the launcher), response body included.
Outcomes by response, each refusing before the operation runs, and none a 500:

- **503 `temporarily_unavailable`** for:
  - a non-200 status;
  - a network failure;
  - a response slower than the timeout;
  - a body that is not JSON;
  - JSON that is not an object (`null`, an array, a number, a string).
- **401 `invalid_token`** for a JSON object whose `active` is not the boolean
  `true` (missing, `false`, or `"true"`).
- **The operation runs** only when `active` is `true`.

Tests:

- `` plain-rs introspection mode > honors only `active`: an inactive token is refused even when its JWT is valid, and an introspected scope grants nothing ``
- `plain-rs introspection failure contract (#873) > a 500 from the introspection endpoint refuses 503 temporarily_unavailable before the operation`
- `plain-rs introspection failure contract (#873) > an unreachable introspection endpoint (connection refused) refuses 503 temporarily_unavailable before the operation`
- `plain-rs introspection failure contract (#873) > a body that is not JSON refuses 503 temporarily_unavailable before the operation`
- `plain-rs introspection failure contract (#873) > a JSON null body refuses 503 temporarily_unavailable, never 500`
- `plain-rs introspection failure contract (#873) > a JSON array, number or string body refuses 503 temporarily_unavailable`
- `plain-rs introspection failure contract (#873) > an object with no active member refuses 401 invalid_token before the operation`
- `` plain-rs introspection failure contract (#873) > an object whose active is the string "true" refuses 401 invalid_token before the operation ``
- `plain-rs introspection failure contract (#873) > a response slower than the introspection timeout refuses 503 temporarily_unavailable within about the timeout`
- `plain-rs introspection failure contract (#873) > active true admits the operation`
- `plain-rs introspection failure contract (#873) > introspects every request: two requests make two calls, and a positive first result does not admit the second once the endpoint says active false`

A
non-active Mission yields `active: false` with `mission.state`
(`composite non-active: active:false WITH mission.state (@spec mission#composite-active) > revoked Mission + valid token: only { active, mission }, state terminated with termination revoked, NO top-level or mission authorization_details`).

**The scope-projection mapping is trusted operator configuration.** Its
ownership, integrity and update procedure are in `src/config/README.md`.
`loadScopeProjection` (`packages/demo-data`) parses it strictly: duplicate
members, unknown members, and a missing or non-boolean `mission_aware` refuse
at load. The AS loads it at startup (or on a reload) and evaluates every
issuance against the loaded mapping; it never fetches it at runtime.
`mission_aware` is the delegated-routing classification: `true` only for a
target that processes the `act` chain and the `mission` claim.

**Lifetimes.**

- **No credential outlives the Mission.** Every credential issued under a
  Mission-bound grant has its configured lifetime or the Mission's remaining
  whole seconds, whichever is shorter (`clampToMission` and the `ttl`
  configuration in `buildProvider`). A Mission with under one second left is
  refused `invalid_grant` with `mission_error` `expired` at the token
  endpoint, never given a token:
  `credentials never outlive the Mission (@spec mission#mission-bound-tokens) > code exchange: the access token, refresh token and authorization code all expire no later than a Mission ending inside their lifetimes`,
  `> a credential minted with under one second of Mission left is refused, never given a 0 s or overrunning lifetime`.
- **Access tokens:** 300 seconds (`config/topology.json`
  `ttls.accessTokenSeconds`), clamped as above. A deferred token is also
  clamped to its approval expiry.
- **Refresh tokens:** a refresh token of a Mission's lineage lives to the
  Mission's `expires_at` (D1384); any other keeps oidc-provider's 14-day
  default. A refresh presented after `expires_at` is refused `invalid_grant`
  with `mission_error` `expired`: the AS still recognizes the token from its
  retained association, and the Mission gate precedes the token's own expiry
  check, as the base orders them. The Mission's expiry commits:
  `credentials never outlive the Mission (@spec mission#mission-bound-tokens) > a refresh after expires_at is refused invalid_grant with mission_error expired, the gate preceding the refresh token's own expiry check, and the Mission's expiry commits (@spec mission-base#gating, #2095)`.
- **Authorization codes and ID Tokens:** oidc-provider's 60 seconds and 1
  hour, clamped as above. The code is minted at the authorization endpoint's
  resume, so a code the clamp refuses there redirects `access_denied`, never
  `invalid_grant`, and no code is issued:
  `credentials never outlive the Mission (@spec mission#mission-bound-tokens) > an authorization resumed with under one second of Mission left redirects access_denied, never invalid_grant, and issues no code`.
- **Refresh gating:** refresh is gated on Mission state.

**Clocks and keys.**

- **Keys:** signing keys are generated at every boot
  (`buildAuthorizationServer`, D25), under the static `kid` `as-token`. Losing
  the previous signing key is not revocation.
  - A consumer that cached the old key keeps accepting tokens issued before
    the restart until their `exp`.
  - `plain-rs` uses jose's `createRemoteJWKSet`, which reloads only when no
    cached key matches the `kid` or the cache is older than 10 minutes. It
    therefore also rejects tokens issued after the restart until its cache
    refreshes.
  - A consumer that refetches the JWKS after the restart can no longer verify
    pre-restart tokens.

  A restart is not a revocation mechanism.
- **Clocks:** oidc-provider applies its default 15-second `clockTolerance`.
  `plain-rs`'s access-token time tolerance is `clockToleranceSeconds` (default
  0, `PLAIN_RS_CLOCK_TOLERANCE_SECONDS` in the launcher). It is passed to jose
  with the injectable `now()` clock. A token is refused once
  `exp <= now - tolerance`, so an issued token stays usable until its `exp`
  plus the declared tolerance. A tolerance that is not a finite number >= 0, or
  a timeout that is not a positive integer, stops `plain-rs` at construction
  (`plain-rs configuration validation > refuses at construction a clock tolerance that is not a finite non-negative number, and an introspection timeout that is not a positive integer`).
  `plain-rs` accepts DPoP proofs whose `iat` is
  within ±60 seconds of now, inclusive (`dpopWindowSeconds`). With the shipped
  values, the JWT-only configuration states a 300-second maximum access-token
  lifetime and a 0-second accepted skew. One synchronized clock is assumed
  across the AS and the Resource Servers. Tests:
  - `` plain-rs access-token time boundaries (injected clock) > with clock tolerance 0, a token whose exp is 1 s before now is refused and one whose exp is 1 s after now is accepted ``
  - `` plain-rs access-token time boundaries (injected clock) > with clock tolerance 5 s, a token 3 s past exp is accepted and one 6 s past exp is refused ``
  - `` plain-rs access-token time boundaries (injected clock) > a DPoP proof whose iat is exactly 60 s either side of now is accepted, and 61 s is refused ``
- **Stores:** the Mission kernel, grants and the token issuance index
  (`TokenIssuanceStore`) are in memory by default
  (`src/docs/control-plane-deployment.md`).

## 3. Behavior by path

The rows describe the reference AS. Rows that need a capability §8 turns off
at the launcher (OIDC values, the delegated and narrowing exchanges)
describe the full assembly. At the launcher those requests get §8's refusal.

| Path | Outcome | Evidence |
|---|---|---|
| AS toward an `authorization_details` audience (tests use the payments audience) | Token carries the entries and the `mission` claim, no `scope`; response has no `scope` member unless OIDC values were granted | `projectMissionBoundScope`/`decideMissionScope` (`provider.ts`); `scope projection at the token endpoint (@spec mission#scope-projection) > omits scope on a Mission-bound token to an authorization_details audience` |
| Issuance to the `scope_only` plain RS | Token carries exactly the projected values; plain RS allows the in-scope call, 403 `insufficient_scope` otherwise | `scope projection at the token endpoint (@spec mission#scope-projection) > a safe projection carries exactly the projected scope, and the plain RS allows the in-scope operation and refuses the other with 403 insufficient_scope` |
| Issuance with a requested subset (`scope=reports.read`) | Exactly the requested safe values, reported in the response | `requested scope and the token response (@spec mission#scope-projection) > a requested scope narrows the projection to exactly the requested values, and the response reports them` |
| OIDC values (`openid`) | id_token issued; response `scope` reports OIDC plus projected values; JWT `scope` carries projected values only | `requested scope and the token response (@spec mission#scope-projection) > OIDC values combine with authorization_details: openid yields an id_token, and the response scope reports the granted OIDC and projected values` |
| Refresh | Re-projected against the current mapping; a version bump alone still projects | `scope projection on derived tokens (@spec mission#scope-projection) > refresh re-projects against the current mapping: a version bump alone still projects, a mapping that no longer proves the value refuses invalid_target, and an audience removed from the mapping fails closed` |
| Revocation | Refresh `invalid_grant`; introspection `active: false`; the introspecting plain RS denies the next call; the JWT-only plain RS keeps accepting until `exp` | `revocation with a scope-only Resource Server (@spec mission#scope-projection) > after the Mission is revoked, refresh refuses invalid_grant, introspection returns active false, and the plain RS in introspection mode denies the next call` |
| Mapping failure (no current entry for the audience, or a mapping failing the strict load) | `invalid_target`; a mapping that fails the strict load stops the AS at boot | `scope projection at the token endpoint (@spec mission#scope-projection) > refuses invalid_target for an audience the mapping does not know`; the refresh test above; `config/scope-projection.json loader (@spec mission#scope-projection) > refuses an ambiguous mapping (a duplicated member name) and an unknown member at load` |
| No safe projection (unenforced constraint, union, aggregation, prefix) | `invalid_target` | `scope projection at the token endpoint (@spec mission#scope-projection) > refuses invalid_target when an entry constraint is not independently enforced by the target, and projects once the mapping declares a control at least as tight`, `> refuses a scope only the union of two entries covers`, `> refuses a scope that aggregates an action the entry does not carry`, `> refuses a prefix scope for an exact entry` |
| Ungrantable requested scope | `invalid_scope` at PAR (resource value for an `authorization_details` target, or a value the mapping does not name), at the decision (a mapped value no entry makes safe, before any Mission exists), and at the token endpoint | `ungrantable requested scope (@spec mission#scope-projection, mission#error-mapping) > refuses invalid_scope at PAR a resource scope for an authorization_details target, and a value the scope-only target's mapping does not name`, `> refuses invalid_scope at the authorization decision a mapped value no carried entry makes safe, before any Mission exists`, `> refuses invalid_scope at the token endpoint when an authorized requested value is no longer safe, and invalid_target when the target's mapping is unknown even though scope was requested` |
| Precedence | Unknown mapping refuses `invalid_target` even when `scope` is requested | the last test above; `projectScope (@spec mission#scope-projection) > an unknown mapping refuses invalid_target even when the request names a scope value` |
| Refresh preservation | A projection-only refusal consumes nothing; after the mapping is repaired the same token succeeds once, then reuse is replay-detected | `refresh preserved on a projection refusal (@spec mission#scope-projection) > a refused rotating refresh leaves the same refresh token valid: once the trusted mapping is repaired it succeeds once, and its reuse gets the ordinary replay treatment` |
| Refresh probing | An unauthenticated or wrong-client refresh gets the client error, not the projection error | `refresh preserved on a projection refusal (@spec mission#scope-projection) > an unauthenticated or wrong-client refresh of a projection-failing token gets the ordinary client error, never a projection error` |
| Narrower refresh | Granted exactly the requested values; a value never granted is `invalid_scope` without consuming the token | `refresh preserved on a projection refusal (@spec mission#scope-projection) > a refresh naming a narrower scope is granted exactly it; a value never granted refuses invalid_scope without consuming the token (#871)` |
| Explicit OIDC-only refresh (`scope=openid`) | At the plain RS: `invalid_scope`, token kept. At an `authorization_details` audience: 200, response `scope` `openid`, no JWT `scope` | `refresh preserved on a projection refusal (@spec mission#scope-projection) > a refresh naming only OIDC values explicitly asks for no resource value: refused invalid_scope at a scope-only target without consuming the token, which then inherits its full granted scope`, `> a refresh naming only OIDC values at an authorization_details target is granted exactly them, with no scope on the token` |
| Inherited grant after a mapping change | Narrowed and reported while a value remains; `invalid_scope` before rotation when none would | `refresh preserved on a projection refusal (@spec mission#scope-projection) > a refresh omitting scope whose inherited grant the current mapping no longer grants, leaving no scope value to report, is refused invalid_scope before rotation; the restored mapping lets the same token succeed`, `> a refresh omitting scope narrows an inherited grant the response can still report: a mode change keeps the OIDC values, an unsafe value drops out, and nothing widens` |
| Delegated routing (`act`-bearing tokens) | Minted only when every audience is `mission_aware: true`, else `invalid_target` before any side effect | `delegated routing on the cross-org exchange (@spec mission#rs-enforcement) > refuses invalid_target, recording no derivation evidence, when the act-bearing token's audience is not classified Mission-aware, even with a safe scope projection`, `> mints the act-bearing token for an audience classified Mission-aware`; `delegated routing of transaction tokens (@spec mission#rs-enforcement) > refuses invalid_target, opening no approval, an act-bearing transaction token for a Challenge-Issuing Resource not classified Mission-aware, and admits it once the resource is`; the JWT-customizer backstop (`formats.customizers.jwt`), invoked directly as oidc-provider calls it: `the JWT customizer backstop, invoked directly (@spec mission#scope-projection, mission#rs-enforcement) > refuses invalid_target an act-bearing Mission-bound payload to an audience not classified Mission-aware or not mapped, and passes it to a Mission-aware audience`, and at the token endpoint on a real same-Mission delegated mint (the opt-in `delegation` capability, off at this launcher, §8): `the JWT customizer backstop on a real delegated mint (@spec mission#rs-enforcement, mission#scope-projection, #870) > refuses invalid_target, issuing no token and keeping no accounting record, when the target stops being classified Mission-aware after the exchange's own routing check` |
| Delegate calling the plain RS | Not supported: a delegated (`act`-bearing) token is refused for it, and the refusal never creates a Child Mission. Child Missions are a separately enabled capability, off at the launcher (§8). In the full assembly the plain RS ceiling entry has no `delegation.children` either (`kernel/child-delegation.ts`) | Refusal: the delegated-routing row above; Child Mission path: §8's child rows |
| Token expiry | `plain-rs` refuses a token once `exp <= now - clockToleranceSeconds` (default tolerance 0), with no operation performed; the DPoP `iat` window is ±60 s inclusive | `plain-rs RFC 9068 / RFC 9449 validation > refuses a wrong typ, a wrong audience or issuer, and an expired token`; `plain-rs access-token time boundaries (injected clock) > with clock tolerance 0, a token whose exp is 1 s before now is refused and one whose exp is 1 s after now is accepted`; `plain-rs access-token time boundaries (injected clock) > with clock tolerance 5 s, a token 3 s past exp is accepted and one 6 s past exp is refused`; `plain-rs access-token time boundaries (injected clock) > a DPoP proof whose iat is exactly 60 s either side of now is accepted, and 61 s is refused` |
| Introspection failure (introspection configuration) | No operation performed, and never a 500. A non-200 status, a network failure, a response slower than the timeout (default 2000 ms), a body that is not JSON, or JSON that is not an object gives 503 `temporarily_unavailable`; an object whose `active` is not the boolean `true` gives 401 `invalid_token` | `plain-rs introspection failure contract (#873) > a 500 from the introspection endpoint refuses 503 temporarily_unavailable before the operation`; `plain-rs introspection failure contract (#873) > an unreachable introspection endpoint (connection refused) refuses 503 temporarily_unavailable before the operation`; `plain-rs introspection failure contract (#873) > a body that is not JSON refuses 503 temporarily_unavailable before the operation`; `plain-rs introspection failure contract (#873) > a JSON null body refuses 503 temporarily_unavailable, never 500`; `plain-rs introspection failure contract (#873) > a JSON array, number or string body refuses 503 temporarily_unavailable`; `plain-rs introspection failure contract (#873) > an object with no active member refuses 401 invalid_token before the operation`; `` plain-rs introspection failure contract (#873) > an object whose active is the string "true" refuses 401 invalid_token before the operation ``; `plain-rs introspection failure contract (#873) > a response slower than the introspection timeout refuses 503 temporarily_unavailable within about the timeout` |
| No introspection caching | Every request makes its own call; a positive result never admits a later request | `plain-rs introspection failure contract (#873) > introspects every request: two requests make two calls, and a positive first result does not admit the second once the endpoint says active false` |
| Narrowing exchange with `actor_token` | `invalid_request` for any target before any side effect; an `act`-bearing subject token is refused too | `unsupported actor context on the narrowing exchange (@spec mission-base#exchange, #2095) > refuses invalid_request any exchange presenting an actor_token, to a scope-only or a Mission-aware target, spending no derivation; the same exchange with no actor succeeds with the projected scope`, `> refuses invalid_request a subject_token that already carries act, rather than stripping it` |

## 4. Provider integration port

These are the hooks an AS implementer builds for this deployment, and where the
reference builds each one. "Transactional" means the hook must commit
atomically with the state it depends on. "Async" means it may run after the
commit without weakening a claim. "In-request" hooks run synchronously inside
the issuing request and must complete before the response; none of them may be
deferred. The full obligation matrix, with transaction and acceptance
boundaries, crash and recovery behavior, tests, and residuals for each hook,
is in [`provider-integration-port.md`](provider-integration-port.md).

| Hook | Reference implementation | Consistency |
|---|---|---|
| Trusted approval input | `decide()` (`provider.ts`); the resolving principal comes from the surface (`ApprovalSessionStore.resolve`, or a scoped service principal behind `allowHeadlessAdjudication`), and a `decide` body naming `approver`/`subject` is refused | In-request; no separate commit |
| Principal resolution | Client: oidc-provider `private_key_jwt` (`config/clients.json`). Subject: the approval console's selection (`x-approval-subject` on its headless decision), checked against `knownSubjects` and `approverApprovesFor`; `login_hint` concerns the Approver (#826). Authority source gates inside `kernel.approve` | In-request, before derivation |
| Derive-and-commit issuance | `kernel.derive` at the decision, then `kernel.approve` (anchors and record through `insertRecord`, deduplicated on `approval_event_id`), then `grant.save()` and `kernel.bindGrant` | MUST be transactional for the record and its anchors. In the reference, `bindGrant` is a separate write after the grant save, not in the record's transaction. Provider token acceptance and derivation counting are not coupled atomically: the provider access-token hook counts inside the provider's own token save, with no reservation, operation identity, or acceptance callback (`src/docs/control-plane-deployment.md`; no atomicity claim, D874) |
| Grant-to-Mission lookup | `kernel.findByGrant`, then the durable append-only `MissionBoundGrantStore`; `missionForBoundGrant` fails closed when the index names a grant whose Mission is gone or a grant of the retired async delegation family or handle (#2095) | Read at every issuance |
| Refresh and revocation gating | `extraTokenClaims` runs `gateDerivation` (the state check `gateDerivable`, then the cap-conditioned counter update `countDerivationInCallerTx`) or `gateActive`; before that, `rotateRefreshToken` runs the same checks without counting (`preCheckRefreshMissionState`: `kernel.checkDerivation`, or the same `gateActive`), so a refusal it detects consumes no refresh token (#914; `provider-integration-port.md` §3.6); `rarThroughEffectiveSet` re-projects through the effective set; `kernel.transition` compare-and-sets state | The state check and the counter update are adjacent synchronous calls with no `await` between them, so they do not interleave within one process, but they are not one conditional update; the count is also not coupled to the provider's token acceptance (see derive-and-commit). Grant destruction MAY be async, because the gate refuses first. A suspension or derivation landing between the refresh pre-check and the save-time gate is still refused there, after rotation, an accepted single-process residual (#914, D772) |
| Scope projection | `decideMissionScope`, shared by the save-time `projectMissionBoundScope` (in `extraTokenClaims`, before the state gates) and the refresh pre-check `preCheckRefreshProjection` (in `rotateRefreshToken`, after client authentication and the token's own checks, before consumption). Also: `earlyScopeRefusal` at PAR, the decision-time check, the narrowing-exchange and cross-org pre-checks, and the response-`scope` middleware | In-request, before any side effect of the issuing request; the refresh pre-check MUST precede consumption |
| Introspection composite `active` | `/introspect` in `makeRoutes`: signature, `at+jwt`, the RFC 9068 claim set, the issuance index (`TokenIssuanceStore`) and `isGrantLive`, then Mission state; audience-minimized through `resourcesForAudiences` | Reads current state per request |
| JWT customizer backstop | `formats.customizers.jwt`: applies the projection's decision and refuses a Mission-bound JWT the projection did not decide, or an `act`-bearing one to a non-Mission-aware audience | In-request |

**Provider-specific notes (oidc-provider 9.10 workarounds).** These are
honest workarounds, not protocol requirements.

- **Intent-only requests get a synthesized `authorization_details`.**
  oidc-provider completes an authorization only when a scope was granted or
  `authorization_details` was requested. For an Intent-only request, `decide()`
  therefore writes the derived authority into the stored interaction as
  `authorization_details`, beside the reserved marker
  `DERIVED_AUTHORIZATION_DETAILS_MARKER`. The approval render and `decide()`
  read the proposal through `clientProposalParam`, which treats a marked value
  as absent. A client cannot send the marker, because oidc-provider's parameter
  allow-list drops it. Tests:
  - `requested scope and the token response (@spec mission#scope-projection) > a Mission created from the Intent alone (no authorization_details, no scope) completes and projects`;
  - `the Intent-only completion workaround is never a client proposal (@spec mission#authority-proposal) > an Intent-only Mission commits no proposal_hash, and re-rendering or re-deciding the same interaction still reads no proposal`;
  - `> a client-sent marker key is dropped: a pushed proposal is still the client's proposal, and an Intent-only request stays Intent-only`.
- **The refresh-token scope is recorded through the code's scope.**
  `issueRefreshToken` sets the authorization code's `scope` to its OIDC values
  plus the projected values, so the refresh token records what was granted,
  and oidc-provider's own RFC 6749 §6 check refuses a refresh naming more.

### Issuance failure and revocation boundaries

The code-flow access-token path, the one this deployment runs, has no
derivation reservation and no authoritative acceptance point across the
provider and Mission stores: the provider's access-token hook counts inside
its own token save, with no operation identity and no acceptance callback
([provider-integration-port.md](provider-integration-port.md) §4.2). The
kernel reservation paths (the ID-JAG continuation and attenuation roots) are
not on this path, and their tests are not evidence for it. The release fence
is the AS's decision to answer: after every response wrapper and the
request-path drain, it refuses a token whose Mission has terminated, with
the gate's own refusal, and nothing is awaited after it (port §4.2). It
records nothing, so it is not an acceptance point. Under D408 the
unsupported cases below are accepted for this reference deployment, with
the dispositions #250 closed under (D874, D885), and no applicable
requirement is thereby satisfied.

| Case | Outcome on this deployment | Evidence or owner |
|---|---|---|
| A revocation committing after the state gate and before the AS releases the token | Refused at the release fence: `invalid_grant` with `mission_error` `revoked`, and no token member. The token was signed, and on the code path indexed with its refresh token saved; none is delivered. The derivation stays counted: its Mission has ended, and the fence refunds nothing (D771, D772). A suspension committing in the same window still delivers, and every state-reading consumer refuses its use | Supported for one process (port §3.5, §4.2): `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > code exchange: a revocation committed after the gate and the signature is refused invalid_grant with mission_error revoked and no token member, where the same exchange without it delivers`, `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > refresh: a revocation committed after the gate and the signature is refused invalid_grant with mission_error revoked and no token member, where the same refresh without it delivers` and `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > a revocation committed while the request-path drain runs, the last awaited step before release, is still refused invalid_grant with mission_error revoked and no token member` (`issuance-release-fence.test.ts`). Across processes it is not claimed (#641) |
| A revocation committing after the release fence | The token is delivered and the revocation is acknowledged after it was answered. A JWT-only Resource Server accepts the token until its `exp` plus tolerance; an introspecting one refuses it on its next request, because introspection reads the current Mission state | The binding's ordering holds: the AS answered before it acknowledged. Code reading |
| A failure after the derivation is counted: a customizer refusal, a signing failure, a throw from the index listener, or on the code path a refresh-token or ID-token failure | The request observes the failure before any token leaves and returns the count (#935, D772) | `a derivation that fails after admission (@spec mission#issuance-gating, #914 ruling 1) > the provider access-token hook: a code exchange that fails after the count, before the token leaves, returns the count (#935, D772)` (`derivation-counting.test.ts`). A crash or a lost response after the count is not observed and stays counted, the fail-safe (D772, D874) |
| A failure after signing, before the issuance index records the token (a throw from the index listener) | The token endpoint fails and the client receives nothing. The signed token is never indexed, and introspection answers `active: false` for a token the index does not hold; the request returns the count (row above) | The count as in the row above; the unindexed token has no test yet |
| A failure after the index records the token, before the response is delivered (on the code path, a refresh-token failure) | The client receives nothing, but the token is indexed. Introspection answers `active: true` for it only while it is unexpired, its Mission `active` and its grant live (`{#composite-active}`); nothing reconciles or revokes it. A retry of the same code revokes the grant (next row) | Unsupported; no atomicity claim (D874). No test yet |
| A lost code-exchange response | A retry of the same code is refused `invalid_grant` and counts nothing: oidc-provider treats it as code reuse and revokes the grant (`authorization_code.js` L84-87). The token the lost response carried then introspects `active: false`, and a JWT-only Resource Server holding it accepts it until `exp` plus tolerance. The Mission stays `active` with no grant until `expires_at` or a revocation. Recovery is a new authorization, whose code exchange is its own counted derivation | Unsupported: there is no operation identity or replay of the lost response (D874). Code reading (port §4.4); no test yet |
| A lost refresh response | This deployment's clients authenticate with `private_key_jwt`, so an approval-grant refresh token rotates only once 70% of its lifetime has passed (`rotateRefreshToken`). Before that, a retry with the same refresh token is a fresh derivation, counted again, and the token the lost response carried stays valid, introspecting as the row above, until `exp`. After rotation, a retry is reuse: refused `invalid_grant`, nothing counted, the grant revoked | Unsupported (D874). Reuse after rotation: `refresh preserved on a projection refusal (@spec mission#scope-projection) > a refused rotating refresh leaves the same refresh token valid: once the trusted mapping is repaired it succeeds once, and its reuse gets the ordinary replay treatment` (`scope-projection.test.ts`); the rest is code reading |

None of these is claimed as a safe refund or an idempotent replay. Within
one process, the AS refuses every derivation it would answer after it
acknowledged a revocation of the Mission. #250 closed with the rest
dispositioned (D874, D885): a crash after the count or a lost response stays
counted (D772, D874); no operation identity replays a lost response (D874);
the window between the approval commit and the code is #1863's, closed with
`core.approval-event.record-code-atomicity` settled at `partial` (D1016,
D1018; §5's last residual); a fenced derivation's count stays spent because
its Mission has ended (D772, D954); and multi-process issuance waits on
#641's deployment trigger.

### Restart and recovery

By default the shipped launcher (`pnpm issuance-only`, `startIssuanceOnly` in
`demo/src/issuance-only.ts`) builds the AS with in-memory stores, so a restart
loses every store. `MISSION_KERNEL_STORE=<absolute path>` keeps the Mission
kernel in that file instead, and requires `MISSION_KEY_RING` (#250; the
inventory is in [control-plane-deployment.md](control-plane-deployment.md)).
It restores the Mission kernel only, never the provider, and it is recovery for
one process on one host. It also requires a recovery witness
(`MISSION_KERNEL_WITNESS`, created once with `pnpm kernel-recovery init`): the
kernel then holds its file exclusively and starts only when the store matches the
witness, so a restored older store is refused rather than resumed
([control-plane-deployment.md](control-plane-deployment.md), Restore admission).
And it requires the provider's cookie-signing keys (`MISSION_COOKIE_KEYS`, a
file of keys of at least 32 characters, one per line, the first signing), so
that an approval interaction begun before a restart is still read after it.

| State | In memory (the default) | File-backed Mission kernel (`MISSION_KERNEL_STORE`) |
|---|---|---|
| Approval evidence and Mission Records (anchors, authority-source roots, `derivation_count`, `grant_id`), lifecycle events, tombstones | Lost | Retained (port §4.5); kernel-level test only: `restart recovery on the declared file-backed store > recovers the unpublished commit, the version high-water and the tombstone across a restart` (`control-plane-fanout.test.ts`) |
| Provider interactions, grants, authorization codes, refresh tokens | Lost | Lost: an outstanding refresh token is unknown, and oidc-provider refuses it `invalid_grant` |
| The issuance index (`TokenIssuanceStore`), `MissionBoundGrantStore` | Lost | Empty |
| Continuation anchors and handles | Lost | Retained, as kernel tables (#1307) |
| Signing identity | Regenerated under the same `kid` with `MISSION_EPHEMERAL_KEYS=1` (D25); kept with `MISSION_KEY_RING` (#831) | Kept: a key ring is required |
| A Mission after the restart | None exists | Stranded: an `active` Mission whose grant is gone stays `active` until `expires_at` or a revocation, and nothing can derive from it |

Consequences, in both configurations:

- A pre-restart access token fails introspection: the AS holds no index row
  for it, and with ephemeral keys not its key either. An introspecting
  Resource Server refuses it.
- With ephemeral keys, a JWT-only consumer that cached the old key keeps
  accepting it until `exp` plus tolerance, and `plain-rs` rejects
  post-restart tokens until its JWKS cache refreshes (§2). With a key ring
  the key does not change, so neither happens. A restart is not revocation
  either way.
- The OAuth binding keeps a retired key resolvable while tokens signed under
  it remain valid (`{#mission-bound-tokens}`). With ephemeral keys a restart
  drops it from the JWKS while pre-restart tokens are still unexpired, so
  that requirement is not met across a restart; a key ring keeps it (#831).
- Every outstanding refresh token is refused; the client starts a new
  authorization.

No test restarts the assembled AS as a new process. In one process,
`issuance-only-kernel-store.test.ts` restarts this deployment's composition
on a key ring and a kernel file and finds the kernel reopened; the other
file-backed outcomes come from the code (port §4.5). Recovery this
deployment does not support is unsupported, not partially durable. Its
restart recovery is accepted with a stated scope (D874, D885): kernel
projections recover; unsupported provider state is invalidated or refused;
and no refresh continuity or recovery from lost storage is established.
#641 owns multi-process claiming and
fencing of the kernel outbox, parked until a second AS process shares one
kernel store. A key ring keeps the AS's signing keys across a restart, and
`pnpm keys` rotates, retires and withdraws them as compromised (#831;
`channel-key-matrix.md`).

## 5. Deployment Profile instance

This uses the architecture's issuance-only example shape, filled with this
deployment's values: the reference AS and `plain-rs`.

- `authorization_details_enforcing` is empty, because no token-only
  `authorization_details`-consuming Resource Server is part of this
  deployment.
- `state_sources` applies to the introspection configuration. The JWT-only
  configuration has none and relies on token lifetime.
- "approved-record integrity" is claimed only in its defined sense: the
  anchors reproduce from the retained record. It is not independent proof
  against an issuer that substitutes both the record and its hashes.
- The retained records are the Mission Record with its approval evidence and
  anchors, its lifecycle events, and the per-token issuance index. By default
  all are in memory and a restart loses them (§4, Restart and recovery). With
  `MISSION_KERNEL_STORE` the Mission Record, its evidence, anchors and events
  are kept; the issuance index is not, and the provider never is. After a
  Mission ends, this deployment keeps its Mission Record, with the recorded
  `intent` and `intent_hash` unchanged, for as long as the kernel store
  exists: until the process restarts by default, and with no time limit
  under `MISSION_KERNEL_STORE`, since nothing purges a Mission Record.

~~~ json
{
  "profile": "mission-issuance-only",
  "assurance_claims": [
    "approved-record integrity", "bounded revocation latency"
  ],
  "mission_issuer": "http://localhost:4400",
  "state_sources": [
    { "type": "introspection", "max_staleness_seconds": 0 }
  ],
  "issuance": {
    "binding": "oauth-core",
    "refresh_gated_on_active_state": true,
    "max_access_token_lifetime_seconds": 300
  },
  "resource_servers": {
    "authorization_details_enforcing": [],
    "scope_projection_only": ["http://localhost:4410/api"],
    "constraint_enforcement_for_scope_only": "refuse_issuance"
  },
  "residual_risks": [
    "no per-action check within a token lifetime",
    "high-consequence classes excluded; no parameter binding",
    "revocation up to 300 seconds at a Resource Server that does not introspect",
    "scope-only constraints not projectable are refused",
    "delegated (act-bearing) tokens are refused for plain-rs, with no automatic Child Mission fallback; Child Missions are off",
    "no cancellation of admitted work: a check completed before revocation does not stop an admitted request",
    "no token-only authorization_details-consuming Resource Server is part of this deployment: payments is the runtime composition, and mcp-saas accepts RAS-issued tokens",
    "evidence is the AS's issuance records only: the Mission Record, its lifecycle events, and the per-token issuance index",
    "plain-rs logs nothing Mission-linked",
    "a restart is not revocation: with ephemeral keys, consumers holding the old key keep accepting pre-restart tokens until exp, and plain-rs rejects post-restart tokens until its JWKS cache refreshes (up to 10 minutes); with a key ring the key does not change",
    "with ephemeral keys a restart drops the signing key from the JWKS while tokens signed under it are unexpired, so the OAuth binding's key-resolvability rule is not met across that restart; a key ring keeps the key, and pnpm keys rotates it (#831)",
    "an introspection call that exceeds its timeout (default 2000 ms) or fails refuses service with 503; the plain RS never falls back to the JWT alone",
    "provider token acceptance and derivation counting are not coupled atomically (no atomicity claim, D874)",
    "the release fence orders a revocation against an issuance within one process only (#641); a revocation committing after the fence is acknowledged after the token is answered",
    "a failure after the derivation is counted is refunded only when the request observes it; a crash or a lost response keeps the count (#935, D772, D874)",
    "a token indexed but never delivered introspects active while unexpired with its Mission active and its grant live; nothing reconciles or revokes it (D874)",
    "no artifact is replayed: a retry after a lost code-exchange response is code reuse, refused invalid_grant with nothing counted, and revokes the grant, leaving the Mission active with no grant; a retry after a lost refresh response is a fresh, counted derivation until the refresh token rotates (D874)",
    "by default the launcher keeps every store in memory: a restart loses Missions, grants, refresh tokens and the indexes; with MISSION_KERNEL_STORE, a key ring and a recovery witness the Mission kernel is kept, never the provider (D874, D885)",
    "the scope-projection mapping's integrity is repository review; it is not fetched or signed",
    "Intent-only requests depend on an oidc-provider workaround (a marked, AS-written authorization_details)",
    "an Intent whose expires_at falls on second 60 is refused invalid_request: RFC 3339 Section 5.7 permits that value at an actual positive leap second, but the server's clock cannot represent one, and it never moves the deadline to another instant (#2095)",
    "the launcher approves through the svc:approver-console service principal, so a Mission it creates records approver_authentication as that registration's acr and an auth_time set at boot: no evidence of a person's login or its freshness. The launcher withholds mission_approval_ceremony_supported for that reason (#2095)",
    "the approval commits the Mission active and bound to its grant one request before the code is issued, so a client that never follows the redirect leaves an active Mission with no code (#1863, D1016, D1018)"
  ]
}
~~~

This is an instance, not a schema. The parked Deployment Profile schema (#424)
is not revived here.

## 6. Negative vector pack

Each vector maps to its ledger rows (`conformance-manifest.json`) and to
existing tests only. "No test yet" marks a vector nothing witnesses.

| Vector | Expected outcome | Ledger row(s) | Existing test (`describe > it`) |
|---|---|---|---|
| Entry constraint the scope-only target does not enforce | `invalid_target` | `core.tokens.scope-ceiling`, `core.scope-projection.semantic-subset-condition`, `resource-access.scope-projection.constraints-independently-enforced` | `scope projection at the token endpoint (@spec mission#scope-projection) > refuses invalid_target when an entry constraint is not independently enforced by the target, and projects once the mapping declares a control at least as tight` |
| Scope only a union of entries covers | `invalid_target` | `core.scope-projection.union-widening-fails`, `resource-access.scope-projection.actions-no-aggregation` | `scope projection at the token endpoint (@spec mission#scope-projection) > refuses a scope only the union of two entries covers` |
| Scope aggregating an action the entry lacks | `invalid_target` | `core.scope-projection.action-aggregation-fails`, `resource-access.scope-projection.actions-no-aggregation`, `resource-access.scope-projection.actions-subset` | `scope projection at the token endpoint (@spec mission#scope-projection) > refuses a scope that aggregates an action the entry does not carry` |
| Prefix scope for an exact entry | `invalid_target` | `core.scope-projection.resource-path-aggregation-fails`, `resource-access.scope-projection.prefix-resource-match-exact` (partial) | `scope projection at the token endpoint (@spec mission#scope-projection) > refuses a prefix scope for an exact entry` |
| No current mapping entry for the audience, no `scope` requested | `invalid_target` | `core.scope-projection.unknown-stale-mapping-fail-closed`, `core.tokens.scope-ceiling` | `scope projection at the token endpoint (@spec mission#scope-projection) > refuses invalid_target for an audience the mapping does not know`; on refresh, `scope projection on derived tokens (@spec mission#scope-projection) > refresh re-projects against the current mapping: a version bump alone still projects, a mapping that no longer proves the value refuses invalid_target, and an audience removed from the mapping fails closed` |
| No current mapping entry for the audience, `scope` requested | `invalid_target` (precedence over `invalid_scope`) | `core.scope-projection.unknown-stale-mapping-fail-closed` | `ungrantable requested scope (@spec mission#scope-projection, mission#error-mapping) > refuses invalid_scope at the token endpoint when an authorized requested value is no longer safe, and invalid_target when the target's mapping is unknown even though scope was requested` |
| A mapping the AS cannot establish as current (fails the strict load) | The AS does not start; no issuance under it | `core.scope-projection.unknown-stale-mapping-fail-closed` | `config/scope-projection.json loader (@spec mission#scope-projection) > refuses an ambiguous mapping (a duplicated member name) and an unknown member at load`; `> refuses an audience whose mission_aware is missing or not a boolean (@spec mission#rs-enforcement)` |
| A changed mapping version (not by itself stale) | Re-projects | `core.scope-projection.unknown-stale-mapping-fail-closed` | the refresh test above; `projectScope (@spec mission#scope-projection) > evaluates the mapping current at each issuance: a changed version still projects` |
| Ungrantable requested value | `invalid_scope` | `core.scope-projection.ungrantable-requested-scope-refused` | `ungrantable requested scope (@spec mission#scope-projection, mission#error-mapping) > refuses invalid_scope at PAR a resource scope for an authorization_details target, and a value the scope-only target's mapping does not name`; `> refuses invalid_scope at the authorization decision a mapped value no carried entry makes safe, before any Mission exists`; `> refuses invalid_scope a Token Exchange naming a value no carried entry makes safe, or an OIDC value where no id_token is issued, and grants a safe requested value` |
| Refresh after a projection-only refusal | Token and grant still valid | `core.scope-projection.refresh-preserved-on-projection-refusal` | `refresh preserved on a projection refusal (@spec mission#scope-projection) > a refused rotating refresh leaves the same refresh token valid: once the trusted mapping is repaired it succeeds once, and its reuse gets the ordinary replay treatment` |
| Delegated token for a Resource Server that is not Mission-aware | `invalid_target`, no side effect, no automatic Child Mission | `core.rs-enforcement.delegated-routing-mission-aware` (partial: the AS issuance gate only) | `delegated routing on the cross-org exchange (@spec mission#rs-enforcement) > refuses invalid_target, recording no derivation evidence, when the act-bearing token's audience is not classified Mission-aware, even with a safe scope projection`; `delegated routing of transaction tokens (@spec mission#rs-enforcement) > refuses invalid_target, opening no approval, an act-bearing transaction token for a Challenge-Issuing Resource not classified Mission-aware, and admits it once the resource is` |
| Token past `exp` at the plain RS | 401 `invalid_token`, no operation | No ledger row covers `plain-rs` | `plain-rs RFC 9068 / RFC 9449 validation > refuses a wrong typ, a wrong audience or issuer, and an expired token`; `plain-rs access-token time boundaries (injected clock) > with clock tolerance 0, a token whose exp is 1 s before now is refused and one whose exp is 1 s after now is accepted` |
| Token within the declared clock tolerance past `exp` | Accepted inside the tolerance, refused beyond it | No ledger row covers `plain-rs` | `plain-rs access-token time boundaries (injected clock) > with clock tolerance 5 s, a token 3 s past exp is accepted and one 6 s past exp is refused` |
| DPoP proof at the `iat` window edge | ±60 s accepted, ±61 s refused `invalid_dpop_proof` | No ledger row covers `plain-rs` | `plain-rs access-token time boundaries (injected clock) > a DPoP proof whose iat is exactly 60 s either side of now is accepted, and 61 s is refused` |
| Introspection outage (non-200, connection refused) | 503 `temporarily_unavailable`, no operation | No ledger row covers `plain-rs` | `plain-rs introspection failure contract (#873) > a 500 from the introspection endpoint refuses 503 temporarily_unavailable before the operation`; `plain-rs introspection failure contract (#873) > an unreachable introspection endpoint (connection refused) refuses 503 temporarily_unavailable before the operation` |
| Introspection body not JSON, or JSON that is not an object (`null`, array, number, string) | 503 `temporarily_unavailable`, no operation, never 500 | No ledger row covers `plain-rs` | `plain-rs introspection failure contract (#873) > a body that is not JSON refuses 503 temporarily_unavailable before the operation`; `plain-rs introspection failure contract (#873) > a JSON null body refuses 503 temporarily_unavailable, never 500`; `plain-rs introspection failure contract (#873) > a JSON array, number or string body refuses 503 temporarily_unavailable` |
| Introspection body `{}`, or `active` not the boolean `true` | 401 `invalid_token`, no operation | No ledger row covers `plain-rs` | `plain-rs introspection failure contract (#873) > an object with no active member refuses 401 invalid_token before the operation`; `` plain-rs introspection failure contract (#873) > an object whose active is the string "true" refuses 401 invalid_token before the operation ``; `` plain-rs introspection mode > honors only `active`: an inactive token is refused even when its JWT is valid, and an introspected scope grants nothing `` |
| Introspection endpoint slower than the timeout | 503 `temporarily_unavailable` within about the timeout, no operation | No ledger row covers `plain-rs` | `plain-rs introspection failure contract (#873) > a response slower than the introspection timeout refuses 503 temporarily_unavailable within about the timeout` |
| A positive introspection result reused for a later request | Never: the next request introspects again and is refused when the endpoint says `active: false` | No ledger row covers `plain-rs` | `plain-rs introspection failure contract (#873) > introspects every request: two requests make two calls, and a positive first result does not admit the second once the endpoint says active false` |
| Revocation cutting off an introspecting plain RS | Next call denied (401 `invalid_token`) | `core.introspection.composite-active`; `core.grant-binding.termination-gates-every-binding` is still todo and does not cite this test | `revocation with a scope-only Resource Server (@spec mission#scope-projection) > after the Mission is revoked, refresh refuses invalid_grant, introspection returns active false, and the plain RS in introspection mode denies the next call` |

The reference cannot tell an audience that was never mapped from one removed
from the mapping: both have no current entry and refuse the same way. The
endpoint tests remove the entry between approval and issuance. The strict
loader runs when `packages/demo-data` is imported (`SCOPE_PROJECTION`), so a
mapping that fails it stops the AS before any issuance.

## 7. Run it

Both configurations run from `src/` with no OpenFGA, PDP or PEP. Install once
with `pnpm install --frozen-lockfile`.

| Configuration | Start | Walkthrough (second shell) |
|---|---|---|
| JWT validation alone | `MISSION_EPHEMERAL_KEYS=1 pnpm issuance-only` | `pnpm issuance-only:walkthrough` |
| JWT plus per-request introspection | `MISSION_EPHEMERAL_KEYS=1 pnpm issuance-only --introspection` | `pnpm issuance-only:walkthrough` |

**What the launcher starts.** `pnpm issuance-only` (`scripts/issuance-only.mjs`
→ `demo/src/issuance-only-serve.ts` → `startIssuanceOnly` in
`demo/src/issuance-only.ts`) starts two servers in one server process:

- **The reference AS**, at `http://localhost:4400`. This is the
  `buildAuthorizationServer` assembly restricted to the capability set of §8
  (`ISSUANCE_ONLY_CAPABILITIES`). `src/server.ts` runs the same assembly with
  no capability set: every default-on capability, with the opt-in
  `device-authorization`, `delegation`, `deferred-approval` and
  `standing-payment-dispatch` off. It is
  the issuer, and its
  JWKS is at `/jwks`.
- **`plain-rs`**, at `http://localhost:4410`, audience
  `http://localhost:4410/api`.

It reads the shipped config:

- `config/topology.json`: ports, resources, the 300 s access-token lifetime,
  and the `as-token` key id.
- `config/scope-projection.json`: the plain RS's `scope_only` entry.
- `config/policy.json`: the plain RS ceiling entry.
- `config/clients.json`: the `ap-agent` client.
- `config/introspection.json`: the `rs-plain` principal, used with
  `--introspection`.

The environment can override the ports with `AS_PORT` and `PLAIN_RS_PORT`.
The audience stays the mapped one. It also chooses the AS's signing keys
(#831): `MISSION_EPHEMERAL_KEYS=1` generates them at each boot, and
`MISSION_KEY_RING=<absolute path>` signs with a key ring created once by
`pnpm keys init --ring <path>`, kept across restarts. A ring requires its key binding record, `MISSION_KEY_BINDINGS=<absolute path>`, kept outside the ring's directory and created with the ring by `pnpm keys init --ring <path> --bindings <path>` (or once for an existing ring by `pnpm keys bind`). The AS refuses to start when the ring holds a recorded `kid` under other key material, as a lost ring recreated by `pnpm keys init` would. Recovery restores the original ring, or replaces it under new configured `kid`s (each role's `keys.<role>.kid` and each consumer's trusted `kid`s), giving up the continuity of everything signed under the old ones; the record notes the replacement (#1815, D945). For development the ring lives at `src/var/keys/as-signing-keys.json` and its record at `src/var/key-bindings/as-key-bindings.json`, which git ignores (`src/.gitignore` ignores `/var/`). From `src/`, `pnpm keys init --ring var/keys/as-signing-keys.json --bindings var/key-bindings/as-key-bindings.json` creates both once, and `MISSION_KEY_RING="$PWD/var/keys/as-signing-keys.json" MISSION_KEY_BINDINGS="$PWD/var/key-bindings/as-key-bindings.json"` names them. The launchers set no default: the variable is always explicit. Neither, both, a
relative path or an unusable ring refuses startup with one `issuance-only:`
line. `MISSION_KERNEL_STORE=<absolute path>` keeps the Mission kernel in that
file (Restart and recovery, above), and requires `MISSION_KEY_RING` and a
recovery witness, `MISSION_KERNEL_WITNESS=<absolute path>` in another
directory, created once by `pnpm kernel-recovery init --store <path> --witness
<path>`, and the provider's cookie-signing keys, `MISSION_COOKIE_KEYS=<absolute
path>`. `src/server.ts` reads the same variables. The launcher adds one input that
`src/server.ts` lacks: the demo's trusted approval input (below).

It writes the per-boot dev credentials, mode 0600, to
`$TMPDIR/mission-issuance-only.credentials.json` (override with
`ISSUANCE_ONLY_CREDENTIALS`): the `ap-agent` private key, which is generated
per boot (D25), the approver's token, the operator's HTTP Basic credentials
and a development service token. The operator can stop Missions belonging
to `ap-agent` without obtaining or reading any token. The agent may request
a `mission:read` client credentials token. These permissions are separate.
Keep the three roles and their credentials separate outside the walkthrough.

**Stopping.** The wrapper (`scripts/run-demo-ts.mjs`) runs the server process
as its only child (`node --import tsx`), forwards SIGINT, SIGTERM and SIGHUP
to it, and exits with its status. The server process closes both servers on
the first of those signals and exits 0. A SIGTERM or SIGHUP sent to the
wrapper's pid alone, or a Ctrl-C (SIGINT to the whole process group), frees
both ports:

- `the issuance-only commands under signals (#873) > SIGTERM to the launcher wrapper's pid alone stops both servers: exit 0 within 10 s and both ports free`
- `> SIGHUP to the launcher wrapper's pid alone stops both servers the same way`
- `> SIGINT to the launcher's whole process group (a terminal Ctrl-C, which reaches the server twice) stops both servers: exit 0 and both ports free`

The walkthrough wrapper works the same way and exits with the walkthrough's
status:
`the issuance-only commands under signals (#873) > the walkthrough wrapper exits with the walkthrough's status: 1 when no deployment's credentials exist`.

**Approval input, not end-user consent.** Step 2 is the demo's trusted
approval input. It is the `svc:approver-console` service principal (approver
`bob`, achieved `acr` `mfa`) behind `allowHeadlessAdjudication`, the same input
the demo stack uses (`demo/src/stack.ts`). The approver identity comes from
that registration, never from the `decide` body. It is not a browser login
and not end-user consent. Its `acr` and its `auth_time`, set at boot, are the
registration's assertion, not the Approver's achieved authentication, so the
launcher withholds `mission_approval_ceremony_supported`. An assembly
advertises that member only where `allowHeadlessAdjudication` is off
(`services/authorization-server/test/approval-ceremony-metadata.test.ts`).
In place of a human presentation, the service fetches the approval page
(`GET /interaction/{uid}`) and approves that rendering's `render_revision`; a
decision naming no rendering, or one the service was never shown, is refused
409 `rendering_required` and creates nothing. The Mission Record names the
registered Approver (`approver`, and `approval_basis.consent_principal`:
`bob`), the Subject the service selected (`alice`), and the registration's
`acr` and `auth_time`, the same for every decision however long after boot it
is made. What decided is kept with the Mission, in the transaction that
creates it: the `service` channel and the `svc:approver-console` principal
whose authenticated request made the decision
(`kernel.approvalDecisionProvenance`). It is no record member, and neither the
record GET, the tokens nor introspection carries it; it outlives the approval
interaction's recorded outcome, which is erased when the interaction's
lifetime ends, and a restart on a file-backed kernel
(`demo/test/issuance-only-headless-approval.test.ts`,
`services/authorization-server/test/headless-decision-provenance.test.ts`).
An assembly with `allowHeadlessAdjudication` refuses `directApprovalRecording`
at construction: a direct approval record asserts a human decision, which the
service does not make.
A deployment replaces the input with its own approver
authentication (`ApprovalSessionStore`). The published approval-authentication
floor (`config/approval-floor.json`) does not apply here: `reports.read` is
not high-risk, so the headless input still completes. A high-risk approval
would need a browser Approver (provider-integration-port.md §3.1).

**The walkthrough** (`runWalkthrough`), over real HTTP. The client discovers
each layer from its own member before PAR: it sends a `mission_intent`
targeting the plain RS where the issuer advertises
`mission_intent_supported`, a base-only request where it advertises only
`mission_supported`, and nothing elsewhere. It sends
`mission_expires_in=86400`, and checks the Mission identifier and expiry, and
for an Intent request the Intent hash and expected account, before using a
token. The proposal is
`reports:report.read`, the request names no `scope`, and the Subject is
`alice`. Each step prints its request and result. Expected output, abridged:

```
1. PAR                     <- 201 {"request_uri":"urn:ietf:params:oauth:request_uri:..."}
2. Approval                <- 200 {"code":"(redacted)"}             (as svc:approver-console)
3. Code exchange           <- 200 {"token_type":"DPoP","scope":"reports.read","expires_in":300,
                                   "access_token_claims":{"aud":"http://localhost:4410/api","scope":"reports.read",
                                   "mission":{"id":"msn_...","issuer":"http://localhost:4400"},"cnf":{"jkt":"..."}}}
4. GET /api/reports        <- 200 {"reports":[]}
5. POST /api/reports       <- 403 {"error":"insufficient_scope", ... scope="reports.write" ...}
6. Revoke                  <- 204 (operator DELETE at the Mission URL, no body)
6a. Refresh after revoke   <- 400 {"error":"invalid_grant"}
6b. GET after revoke       <- 200 {"reports":[]}                                    JWT only: honored until exp
6b. GET after revoke       <- 401 {"error":"invalid_token","error_description":"the access token is not active"}
                                                                                    with --introspection
```

Step 6a's refusal has two independent causes:

- the record endpoint destroys the Mission's grant on a terminal
  transition;
- the issuance gate refuses a non-active Mission.

Either alone refuses the refresh.

CI runs the same two walkthroughs in process:
- `the issuance-only walkthrough (#873) > JWT only: reports.read is issued and served, reports.write is refused insufficient_scope, and after revocation refresh is refused while the access token is still honored until exp`
- `the issuance-only walkthrough (#873) > JWT plus introspection: the same path, and after revocation the next call is refused invalid_token`

## 8. Enabled capabilities

The launcher passes `ISSUANCE_ONLY_CAPABILITIES` (`demo/src/issuance-only.ts`)
as `buildAuthorizationServer`'s `capabilities` option
(`services/authorization-server/src/adapters/capabilities.ts`). The issuance
profile is always on. The base record endpoint handles revocation. Introspection,
Revocation propagation and Derivation Limits are enabled. Every other one is
off, and a request for it gets the standard refusal its path already uses. With no `capabilities` set,
the assembly is the full reference provider: every capability except the
opt-in ones (`OPT_IN_PROVIDER_CAPABILITIES`: `device-authorization`,
`delegation`, `deferred-approval` and `standing-payment-dispatch`), which are
on only where a capability set names them. The shared demo composition with
the AS names `standing-payment-dispatch`; this launcher's set names none of
them, and neither does any other deployment's.

### Record endpoint configuration

The launcher also passes `missionRecords` to `buildAuthorizationServer`.
This selects the base contract for this deployment. A deployment that omits
it retains the legacy routes and does not advertise `mission_supported`.
With `MISSION_KERNEL_STORE` the launcher advertises no Mission metadata
member (`mission_supported` and each layer's): after a restart, an approval
decision delivered again receives the first decision's response, whose code
the restarted provider never held. That is a limit of the provider's state,
not of the outcome, and the members stay withheld until the provider's state
is durable (Restart and recovery, above):
`approval-retry-restart.test.ts`, `an assembly whose kernel is kept across restarts withholds the Mission metadata, as a decision delivered again after a restart receives a code the restarted provider never held (@spec mission-base#metadata, mission-base#approval, #2095) > the same Mission Record assembly advertises the base and every layer in memory, and none of them with its kernel kept in a file and the provider's cookie-signing keys kept with it; both serve the Mission Record endpoint`.
The walkthrough (`pnpm issuance-only:walkthrough`) therefore refuses at
discovery, before PAR, and creates no Mission:
`issuance-only-kernel-store.test.ts`, `issuance-only with a kernel store (#250) > with its kernel kept in a file, the launcher advertises no Mission metadata member, so the walkthrough refuses at discovery, before PAR, and creates no Mission (@spec mission-base#metadata, #2095)`.
The demo client (`submitMissionApproval`) drives such an issuer only in
legacy mode, where `legacyIssuers` lists it, as it lists the default issuer.
Do not infer support from `mission_bound_authorization_supported` or from
the list of individual companion capabilities.

The demo client (`submitMissionApproval`) verifies Mission Intent support
from the issuer's metadata before every PAR, and the Binding Profile's from
its own member where it requires the profile, with or without
`mission_supported`. It skips the Intent check only in legacy mode: toward an
issuer the deployment lists in `legacyIssuers` (`config/topology.json`, or
`MISSION_LEGACY_ISSUERS`) that advertises none of the Mission members the
client reads. A missing `mission_supported` member alone never skips it. The
migration to the Mission Record configuration retires legacy mode
(`config/README.md`, `topology.json`).

- Register each token client with a confidential authentication method.
  The launcher grants `ap-agent` only `mission:read` for its own Missions.
  Use the client credentials grant with `resource` equal to the discovered
  `mission_record_endpoint`. Its opaque bearer token lasts 300 seconds.
  An operator has separate Basic credentials and an explicit list of
  client identifiers whose Missions it may end.
- Submit the requested maximum lifetime in seconds at PAR. When using
  a signed Request Object put the numeric lifetime, Intent envelope and
  any authorization details inside the object. Retain the submitted
  Intent for first-response verification. Account expectations come
  from the task and remain independent of the token response.
- Use the record URL for GET or DELETE. A deployment enabling Status
  can serve a signed GET with `Accept: application/mission-status-response+jwt`
  and a fresh `Mission-Nonce`. Configure each projection audience explicitly.
  The launcher leaves signed reads disabled. A DELETE confirmation has no
  body. A separate authorized reader can fetch the resulting state.
- The example uses loopback HTTP and local client credentials. It
  does not accept externally issued, certificate-bound or DPoP-bound
  management tokens. Use TLS outside the local example. Keep operator
  credentials out of browser sessions and logs.

### Disabled capabilities

- A custom grant that is off is not registered, so `/token` answers
  `unsupported_grant_type`. It is also removed from every client's
  `grant_types`, and the child client is not registered.
- An exchange profile that is off while the exchange grant is registered for
  another profile answers `invalid_request`.
- A lifecycle operation that is off answers `invalid_request` before any
  Mission lookup.
- An endpoint that is off answers 501 `temporarily_unavailable`, its
  unconfigured response.
- A route that is off is not served (404).
- A metadata member that is off is not advertised.

Each row with a test names it in
`demo/test/issuance-only-capabilities.test.ts`, under `the issuance-only
launcher refuses every excluded path (#873)` unless the row says otherwise.

| Capability | Status | Refusal | Test |
|---|---|---|---|
| PAR, authorization code with PKCE, DPoP-bound JWT access tokens | On | | `the issuance-only walkthrough (#873)`, both tests |
| Refresh, scope projection | On | | the same |
| Introspection (`introspection`: `/introspect` and its metadata) | On | plain-rs calls it only with `--introspection`. Off, the route is not served (404), neither member is advertised, and construction refuses a configured introspection principal | `the issuance-only walkthrough (#873) > JWT plus introspection: the same path, and after revocation the next call is refused invalid_token`; the switch itself, `services/authorization-server/test/introspection-capability.test.ts` |
| Revocation propagation (`revocation-propagation`: `mission_max_stale_seconds`) | On | The bound the 300-second access-token lifetime is sized to. Off, the member is not advertised | `the metadata advertises only the enabled surface`; the switch itself, `services/authorization-server/test/revocation-propagation-capability.test.ts` |
| Derivation Limits (`derivation-limits`: `requested_derivation_limit` and `derivation_limit`) | On | Off, intake refuses `requested_derivation_limit` 400 `invalid_request` (Closed top levels), no Mission establishes a limit, and no approval page renders one. Turning it off removes no earlier commitment: a Mission keeps its own limit, still enforced, and a child or dispatched instance under a standing consent that committed a finite maximum is refused, since only a fresh human approval replaces that maximum | the switch itself, `services/authorization-server/test/derivation-limits-capability.test.ts`; the restart with it off, `services/authorization-server/test/child-delegation.test.ts` and `services/authorization-server/test/template.test.ts`, each under `with Derivation Limits turned off after ...` |
| Record `DELETE` | On | 204 without a response body | the same two walkthrough tests, step 6 |
| Lifecycle `suspend`, `resume`, `complete` | Off | The Lifecycle endpoint is not served (404), and under the record policy neither is the development route (D1468); the Mission stays `active` | `the lifecycle suspend, resume and complete operations reach no served Lifecycle endpoint and no development route (404), and the Mission stays active` |
| Self-Exchange (a no-actor Token Exchange of the Mission's access token) | Off | 400 `unsupported_grant_type`; the Mission still refreshes | `an ordinary token exchange of the Mission's access token, and one requesting a refresh token (request_refresh_token), are each refused unsupported_grant_type with no token and no Mission member, and the Mission still refreshes (@spec mission#self-exchange, #2095)` |
| A Token Exchange requesting a refresh token (`request_refresh_token`) | Never served | No capability serves it. Here 400 `unsupported_grant_type`, because the exchange grant is not registered; an assembly that registers the grant refuses it 400 `invalid_request` with neither Mission member, before anything is issued | the same test; the full assembly, `services/authorization-server/test/narrowing-exchange.test.ts`, `a Token Exchange requesting a refresh token family (@spec continuation#transport-async, mission-base#exchange, #2095) > request_refresh_token, with any value, is refused invalid_request with neither Mission member before the subject token is read: no access or refresh token, no grant, reservation or derivation, and a creation_request_id naming a recorded operation replays nothing` |
| Same-Mission delegation (`delegation`: a designation and its redemption) | Off (opt-in) | 400 `unsupported_grant_type` | `same-Mission delegation (a designation and its redemption) is refused unsupported_grant_type (@spec mission#delegation, D449)` |
| Child Missions: creation exchange | Off | 400 `unsupported_grant_type` | `child creation token exchange (requested_token_type jwt) is refused unsupported_grant_type` |
| Child Missions: jwt-bearer redemption | Off | 400 `unsupported_grant_type`, here for the Mission's own access token presented as the assertion; the Mission still refreshes, and the child client is not registered (401 `invalid_client`) | `the jwt-bearer grant, presenting the Mission's access token as its assertion, is refused unsupported_grant_type with no token and no Mission member, the Mission still refreshes, and the child client is not registered (#2095)` |
| Cross-domain projection (ICA to an ID-JAG) | Off | 400 `unsupported_grant_type` | `cross-domain continuation (ICA subject token to an ID-JAG) is refused unsupported_grant_type` |
| Cross-organization delegation chains | Off | 400 `unsupported_grant_type` | `the cross-organization chain exchange is refused unsupported_grant_type` |
| Expansion exchange | Off | 400 `unsupported_grant_type` | `the expansion exchange (requested_token_type access_token) is refused unsupported_grant_type` |
| AROP deferred grant (DTR) | Off | 400 `unsupported_grant_type` | `the AROP deferred grant is refused unsupported_grant_type` |
| Deferred Mission Approval (`deferred-approval`: `completion_mode=deferred` creation, its `mdfr_` poll and `governed_policy` completion) | Off (opt-in) | The hint is ignored and the request reaches the approval interaction; with the AROP grant off too, the deferred grant is not registered (400 `unsupported_grant_type`) | no test in this launcher; on the default assembly, `services/authorization-server/test/deferred-mission-approval-endpoint.test.ts`, `Deferred Mission Approval capability (@spec deferred-approval#deferred-approval, deferred-approval#policy-completion) > is off by default (the hint is ignored, an mdfr_ code is unknown, nothing is advertised), and where on advertises deferral and its cancellation` |
| Templates: dispatch grant and the admin routes | Off | 400 `unsupported_grant_type`; `/templates`, `/templates/proposals` and `/templates/{id}/lifecycle` answer 501 `temporarily_unavailable` | `template dispatch is refused unsupported_grant_type, and the template admin routes answer 501` |
| Containment: lifecycle `contain` | Off | The Lifecycle endpoint is not served (404); the Mission stays `active` at version 1 | `the lifecycle contain operation reaches no served Lifecycle endpoint (404) and the Mission stays active` |
| Containment: protected-event ingestion | Off | 501 `temporarily_unavailable` | `protected-event ingestion answers 501 temporarily_unavailable` |
| Entry discharge (lifecycle `discharge`) | Off | The Lifecycle endpoint is not served (404) | `the lifecycle discharge operation reaches no served Lifecycle endpoint (404)` |
| Mission Status (`status`) | Off | No signed Mission Status. The development route `/missions/{id}/status` is retired on every deployment and answers 404 | `the Mission Status operation is not served (404)` |
| Mission Status List (`/statuslist/{id}`) | Off | 404 `not_found` | `the Mission Status List is not served (404 not_found)` |
| Transaction authorization (`/transaction`) | Off | 501 `temporarily_unavailable` | `transaction authorization answers 501 temporarily_unavailable`. The launcher also passes no `transactionAuthorization`, so the capability gate is shown on an assembly that wires it: `capability gates the launcher's wiring shadows, and the default assembly (#873) > an assembly that wires transaction authorization and dev issuance but leaves both capabilities off answers 501 and advertises neither` |
| Dev ordinary-token route | Off | 501 `temporarily_unavailable` | `the dev ordinary-token route answers 501 temporarily_unavailable`, and the same wired-assembly test |
| OIDC (`openid`, `profile`, `email`, `offline_access`; userinfo; RP-initiated logout) | Off | 400 `invalid_scope` at PAR, with or without a Mission Intent; `/me` and `/session/end` are not served (404). No grant can carry `openid`, so no ID Token is issued | `OIDC is off: openid is refused invalid_scope at PAR, and userinfo and RP-initiated logout are not served` |
| RFC 7009 token revocation (`/token/revocation`) | On | A refresh token ends the lineage. This endpoint refuses an individual JWT with `unsupported_token_type` | `the JWT cannot be revoked individually and revoking the refresh token ends the Mission exactly once` |
| `mission_attenuation_supported` | Never advertised | No capability controls it, and no assembly advertises it. The token endpoint takes no attenuation root request (an `attenuating_agent_token` authorization detail). The member returns only with that surface and an integration test that exercises it | `the metadata advertises only the enabled surface`, and `capability gates the launcher's wiring shadows, and the default assembly (#873) > the default assembly (no capability set) is the full provider: every grant registered and every capability member advertised, and no withdrawn member` |
| `service_catalog_endpoint` | Never advertised | No capability controls it, and no assembly advertises it. The catalog is in-process; no HTTP route serves it. The member returns only with a served route and an integration test that fetches it | the same two tests |
| `delegated_refresh_token_profile_supported` | Never advertised | No capability controls it, and no assembly advertises it. No Token Exchange issues a refresh token (the `request_refresh_token` row above) | the same two tests |
| Runtime profiles (PEP, PDP, enforcement scope) | Off | Not started: no PDP, PEP or `mcp-payments` runs | |
| Mission Signals | Off | No lifecycle subscriber is injected | |

Every 400 `unsupported_grant_type` in this table issues no token and carries
no Mission member (`mission_error`, `mission_refusal`); each test asserts both.
The metadata test also checks that `grant_types_supported` is `implicit`,
`authorization_code`, `refresh_token` and `client_credentials`, without the
Token Exchange or jwt-bearer grant. oidc-provider always lists
`implicit`, its token endpoint refuses it, and no client registers a response
type that uses it. The test checks too that the discovery document has none
of the off members (`mission_child_delegation_supported`,
`identity_continuation_supported`, `transaction_authorization_endpoint`,
`userinfo_endpoint`, `end_session_endpoint`). It also checks that the
document withholds `mission_approval_ceremony_supported`, since the launcher
approves through a headless service principal, and advertises
`mission_commitments_supported`, which headless approval does not withhold.

**Exchange profiles behind one gate.** At the launcher every token-exchange
row is refused by the same gate, because the exchange grant is not
registered. Each profile also has its own gate inside the exchange handler,
for an assembly that registers the grant for some other profile. One such
gate is tested:
`capability gates the launcher's wiring shadows, and the default assembly (#873) > with the exchange grant registered for one profile, a disabled profile's exchange is refused invalid_request`.
The child-creation, continuation, cross-org and expansion branch gates have
no test of their own yet.

**The default stays the full provider** (every default-on capability).
`capability gates the launcher's wiring shadows, and the default assembly (#873) > the default assembly (no capability set) is the full provider: every grant registered and every capability member advertised, and no withdrawn member`.

A reader adopting this deployment depends only on the "On" rows.

## 9. Pinned adoption closure

**Implementation revision.** The implementation this document describes is
the commit that last changed it,
`git log -1 --format=%H -- src/docs/issuance-only-deployment.md`, or the merge
commit of the PR that published it. Check it out, then run
`pnpm install --frozen-lockfile` from `src/`.

**In-repo drafts, each at `git log -1 --format=%h -- <draft>.md`:**

| Draft | Revision | Role |
|---|---|---|
| `draft-mcguinness-oauth-mission-base.md` | `5b0b80a4e` | Lifetime, first response, grant lineage and Mission Record endpoint |
| `draft-mcguinness-oauth-mission.md` | `5b0b80a4e` | OAuth binding and token issuance |
| `draft-mcguinness-oauth-mission-binding-profile.md` | `040d142c2` | Composition and issuer-wide discovery |
| `draft-mcguinness-oauth-mission-intent.md` | `5b0b80a4e` | Intent submission and confirmation |
| `draft-mcguinness-oauth-mission-approval-ceremony.md` | `5b0b80a4e` | Account selection and confirmation |
| `draft-mcguinness-oauth-mission-commitments.md` | `5b0b80a4e` | Input commitments |
| `draft-mcguinness-oauth-mission-derivation.md` | `5b0b80a4e` | Derivation from the proposed or configured authority |
| `draft-mcguinness-oauth-mission-resource-access.md` | `c621d31d7` | Resource access entries and scope projection |
| `draft-mcguinness-oauth-mission-status.md` | `5b0b80a4e` | Revocation propagation |
| `draft-mcguinness-oauth-mission-issuance-grant.md` | `ba5aed760` | Informative reference for projection of effective authority |
| `draft-mcguinness-mission-architecture.md` | `f7b0a1b71` | Architecture and terminology |

The full assembly also serves exchanges and child creation. This
launcher does not claim those paths or the Runtime overlay.

**Ending a Mission.** A dedicated operator sends a bodyless `DELETE`
to the advertised record URL. The server checks the operator's policy,
records termination, and destroys the provider grant. A retry preserves
the original reason. A 204 gives no signed receipt. This configuration
serves neither signed Status reads nor a Lifecycle endpoint. The optional
Status deployment in `request-object-submission.test.ts` verifies a fresh
signed read by a separately authorized reader after deletion.

**RFCs used on this path:**

- RFC 6749 (OAuth 2.0)
- RFC 6750 (bearer tokens and the `WWW-Authenticate` challenge)
- RFC 7515 (JWS), RFC 7517 (JWK) and RFC 7519 (JWT)
- RFC 7523 (`private_key_jwt` client authentication)
- RFC 7636 (PKCE)
- RFC 7638 (JWK thumbprint, `cnf.jkt`)
- RFC 7662 (introspection)
- RFC 7800 (`cnf`)
- RFC 8707 (resource indicators)
- RFC 9068 (JWT access tokens)
- RFC 9126 (PAR)
- RFC 9396 (RAR, `authorization_details`)
- RFC 9449 (DPoP)
- RFC 3986 (URIs)

**Dependencies, from `src/pnpm-lock.yaml`:**

| Package | Version | Used by |
|---|---|---|
| `oidc-provider` | 9.10.0 | the AS |
| `jose` | 6.2.3 | the AS (`^6.1.3`), plain-rs (`^6.1.3`), and `oidc-provider` itself |
| `better-sqlite3` | 12.11.1 | the Mission kernel store (`@mission/store`) |
| `tsx` | 4.23.1 | the launcher and walkthrough |
| `pnpm` | 11.15.1 | `packageManager` |
| Node.js | `>=22` (`engines`) | oidc-provider supports the v22 LTS; the shell runs below used v23.10.0, for which oidc-provider prints an "Unsupported runtime" warning |

## 10. Status

A reference deployment of the issuance-only floor, accepted under D408 as a
bounded reference deliverable. It is not an owner-accepted conformance class,
not full floor conformance, and makes no production-readiness claim. Provider
acceptance and recovery guarantees are unsupported, with the scope #250
closed under (D874, D885), and the mandatory requirements they bear on are
not waived. #253's AS-native
deployment builds on this floor and inherits these limits.

#873's acceptance, item by item:

| Acceptance item | Evidence |
|---|---|
| `provider-integration-port.md` with the eight-column matrix and visible unsupported obligations | [provider-integration-port.md](provider-integration-port.md) (#893, D184) |
| Each revoke-during-issuance and failure-after-counting, signing or acceptance case has a test or an explicit unsupported outcome and owner; no kernel reservation witness is claimed as provider evidence | §4, Issuance failure and revocation boundaries |
| Every persistence claim states its restart outcome or cites its test; nothing durable is inferred from a file-backed Mission kernel | §4, Restart and recovery; port §4.5 |
| Every advertised claim cites a test or is narrowed to an explicit residual; the implementation and the complete applicable specification set are pinned | §1 to §6 (every `describe > it` citation in this document and the port resolves to a test); §9 |
| Final checks and a completion D-row; no normative text, #424 schema, or high-consequence or runtime claim | The closing PR's checks; its D-row on merge |
