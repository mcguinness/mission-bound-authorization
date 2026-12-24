# PR #2095 review journal, through `ae86908c4`

The description of #2095 as it stood on 2026-12-20 at head `ae86908c4`, moved here verbatim when the description was condensed (D1447). It keeps every round's steps, calls, rulings, mutants and verification, including superseded decisions. The decision rows are in `src/PLAN.md` on `main`.

---

This draft implements the specification rewrite from the [processing plan in #2093](https://github.com/mcguinness/mission-bound-authorization/pull/2093) on a separate review branch for #2094, per D1376. #2093 stays open. No merge, publication or deployment is requested, and the PR stays a draft.

**Review status.** Stage 3 is under way (D1422). Stage 2 is complete and the minimum-core architecture frozen (D1418, D1419). Stage 3 covers W0, W1a, W1b and W2: housekeeping, the base on real endpoints with an enforcing resource server, the independent extension cases on the fixture, and the single-issuer Lifecycle cutover. Stage 4 (W3, W4) and Stage 5 (W5, W6) follow. W0, W1b, W2 slice 1 (conditional revocation) and W1a parts A (reference), B (fixture) and C (cross-implementation) are on this branch; W1a's calls were ruled in D1435 and D1438; its closeout, the fixture's clock correction and a checked-in advertisement gate are on this branch (D1436 to D1439). W2 route retirement (D1441) is under way: slices 1 to 3 of seven and the fixture's `nbf` fix are on this branch. Every applicable base row under the claimed capabilities is tested. Stage 3 remains open. See the Stage 3 section. The PR remains a draft and is not to be merged to `main`.

## Architecture

An arrow means "normatively requires"; a dashed arrow, "uses when present". Mission-Bound Authorization for OAuth 2.0 also cites each layer directly.

```mermaid
flowchart BT
  base["OAuth 2.0 Mission (base)"]
  intent["Intent"]
  ceremony["Approval Ceremony"]
  cons["Commitment construction<br/>(one scope of Commitments)"]
  com["Commitments layer<br/>approval event, entry and authority commitments"]
  deriv["Derivation"]
  profile["Binding Profile"]
  binding["Mission-Bound Authorization for OAuth 2.0"]
  intent --> base
  intent --> cons
  ceremony --> base
  com --> base
  com --> cons
  deriv --> base
  deriv --> cons
  profile --> base
  profile --> intent
  profile --> ceremony
  profile --> com
  profile -.->|optional| deriv
  binding --> profile
```

| Document | Metadata member | Requires | Lines |
|---|---|---|---|
| OAuth 2.0 Mission (base) | `mission_supported`: base-only requests accepted | nothing in the family | 1,787 |
| Intent | `mission_intent_supported` | base; the Commitment construction scope of Commitments, not the Commitments layer | 653 |
| Approval Ceremony | `mission_approval_ceremony_supported` | base | 663 |
| Commitments | `mission_commitments_supported` | base | 586 |
| Derivation | `mission_derivation_supported` | base; the Commitment construction scope of Commitments, not the Commitments layer | 289 |
| Binding Profile | `mission_binding_profile_supported` | base, Intent, Approval Ceremony and Commitments; Derivation optional | 431 |

An independent specification can adopt the base alone, with its own intent representation, approval mechanism and credential model; the Binding Profile is one composition of the layers, not a prerequisite. The construction moved from the retired Anchors document into Commitments at the fold (D1408); Intent and Derivation use only that scope.

## Stage 3 (D1420 to D1430, D1434)

**Plan.** The #2093 processing plan was reconciled item by item against `c56afcfdd`: 271 items, of which 105 done, 136 partial, 25 remaining and 5 superseded. Each of the 161 unfinished items has one destination (D1421). D1422 approved Stage 3 with amendments:
- W1a runs without scope projection;
- conditional revocation is kept through an RFC 9110 `If-Match` precondition in Status;
- authenticated resource metadata (base, "Mission-Governed Resources") is retained and demonstrated in W1a;
- the admission test for any future base requirement is kept;
- the stage exits only on all eight gates. A failed applicable minimum-core interoperability case blocks completion.

**W0 (housekeeping), `9f244b50d..cf864a32d`.**
- `9f244b50d` merges `main`, which changed only `src/PLAN.md`.
- `7bb854666` aligns the base's Security Considerations "Scope" paragraph with the subset rule's exception by cross-reference, with no keyword change. This corrects a contradiction under the D1419 bar. `4508fca3f` refreshes the pin.
- `2097d522e` splits `base.gating.ended-refusal-non-exchange`, which claimed refresh and the authorization code but was witnessed by refresh only:
  - `base.gating.ended-refusal-code` is unconditional, witnessed by a code redeemed after the record DELETE in four store conditions;
  - `base.gating.ended-refusal-refresh` is gated on the new capability `base.renewal-refresh`.

  A configuration that issues no refresh tokens keeps the code claim. The same commit says what keeps `base.rs-enforcement.mission-required` partial: the fixture asserts `invalid_token` and `resource_metadata` under local validation only.
- `d5a2b55c7` labels the base-only walkthrough a scope-projection demonstration. Its token carries `scope` projected from the Resource Access entry, and `plain-rs` authorizes on it.
- `cf864a32d` updates `SPEC_VERSIONS.md` for the base, Binding Profile and Derivation. It also notes that the family cites `draft-ietf-oauth-deferred-token-response` (-01, as rendered), while the reference is pinned to `draft-gerber-...-00` and has not been reviewed against it.
- Results: 3,468 rows (1,879 tested, 463 partial, 1,123 todo, 3 blocked); collect OK; the 18 repo checks pass. The per-layer gate stays at 0 open: base 70 rows, or 71 when `base.renewal-refresh` is claimed.

Other unconditional base rows apply only where refresh tokens exist (`lineage.outside-refresh-refused`, `lineage.refresh-token-membership`, `lineage.several-tokens-revoke-none`, `gating.refresh-unreplaced`, `gating.ended-unreplaced-mission-error`, `lifecycle.rfc7009-refresh-revocation`). They take the same gate before any configuration that never issues refresh tokens.

**W1b (independent extension cases on the fixture), `cf864a32d..89b5750d0`.** The Intent Token and schema cases move from design evidence to HTTP evidence on the fixture's own authorization server, resource server and client. The reference implementation is unchanged.
- **Intent Token (-05 Pattern B):**
  - a server that ignores the signed input is detected, and its tokens are revoked unused;
  - wrong and unsupported approval contexts are refused, and an attested instruction issues nothing until the user it names approves;
  - a reissued input gets no second approval, no fresh limit and no revival;
  - the external cumulative limit holds across refresh and exchange with `mission_refused`, and an unavailable check issues and releases nothing.

  Step-up is recorded as the extension's own check, not implemented.
- **Schema (-01):**
  - an invented work reference is refused at the resource and in a request;
  - a merchant alias is enriched to its canonical identifier before approval, and the disclosure, record, token and resource carry the canonical value;
  - a changed merchant is refused at the resource;
  - after the cutoff, a kept work instance or evidence reference authorizes no next task.
- **Resource server:** a bounded introspection cache, off by default. A response's age counts from the AS's observation, through transit and an intermediate cache.
- **README (exit gate 5):** a table of 16 Pattern B points and one of 16 schema -01 points that do not map onto the base without an extension or a private agreement. Each point is marked realized, partly realized or not realized.
- **Ledger (`89b5750d0`), all fixture evidence:**
  - `base.window.rs-reuse-age` and `base.token-response.no-downgrade` become tested;
  - `rs-fail-closed` and `window.stop` gain witnesses and stay partial.
- **Results:**
  - fixture: 72 tests, up from 61; every earlier title byte-identical; no assertion weakened;
  - 42 mutants, each killed by its assertion; two were re-run independently;
  - ledger: 3,468 rows (1,881 tested, 462 partial, 1,122 todo, 3 blocked);
  - gate: 0 open (base 71).

**W1a part A (reference RC1 to RC6, D1424), `878cce689..88567482c`.** No draft edit.
- RC1 and RC2: the authorization server reads a `locations`-keyed entry of a deployment-defined type at every base step (approval floor, approved audience, projection, issuance, refresh, introspection, exchange); resource-server readers still refuse types they do not register. Registrations are passed explicitly per server, with no global hook.
- RC3: a deployment-defined type may supply its own `subset` comparison, declared as `narrowing` and only so. Both entries are validated first; only same-type entries are compared; equality is the fallback; a throw or any answer but `true` refuses; one reference entry bounds each candidate; audience is checked separately from `locations`. A number whose text carries a fraction that binary64 rounds away is refused by the type's definition. All seven D1424 comparator cases are witnessed.
- RC4 (option A): `bearerTokenExchange`, off by default. A confidential client exchanging an unbound subject token gets a Bearer token, or one bound to a valid proof's key; a public client is refused; a DPoP-bound subject needs a proof under its key; another mechanism is refused; an invalid proof is never treated as absent; `dpop_bound_access_tokens` is honored; no refresh token, no new lineage, no new metadata or parameter.
- RC5: refresh responses carry `mission_id` and `mission_expires_at`; first-issuance members stay off refresh.
- RC6: `token-exchange`, Token Exchange alone, beside the base-only configuration, which then advertises `mission_supported` and the exchange grant; every profile-defined exchange token type is refused `invalid_request`. Every adjacent pair of the base's six exchange steps is witnessed there. Delegation and every profile defining an exchange token type still imply the same-Mission exchange: accepted as a reference limit for Stage 3 and revisited with the routing table in W3 (D1429). `208ce389b` makes `token-exchange` effectively enabled wherever a profile serves the exchange (D1429).
- Ledger `09c75c579`, corrected in `88567482c`: new model capability `base.exchange-token-types`; `base.exchange-types.exchange-rules-apply` now applies where an exchange and such a type are both enabled (D1424); `unbound-subject-confidential`, `check-order` and `token-response.other-responses` become tested; eight tested rows gain reference witnesses. `no-refresh-token` stays partial: the designation, delegated exchange, continuation and cross-org exchange responses are not yet asserted to carry no refresh token, so the reference does not yet claim `base.token-exchange` across all its configurations.
- Results:
  - 46 mutants: 37 killed on the forbidden output or on the step order; 2 disabling mutants caught by positive tests; 4 still refused by another check and killed on the exact code or description; 1 caught by a list assertion; 2 survive by redundancy (each of the four subset sites is witnessed alone, and removing two issues 60000, which is caught); four were re-run independently;
  - combined head: tsc clean; 6,341 tests pass in 363 files (authorization server, mission-core and demo);
  - ledger: 3,475 rows (1,905 tested, 456 partial, 1,111 todo, 3 blocked); gate: 0 open (base 71); with `base.token-exchange` claimed, 74 rows and 1 open (`no-refresh-token`).

**W1a part B (fixture corrections and parties, D1424, D1426), `8f1f3334f..7bee0a776`.** Fixture only; the reference is unchanged and the fixture still imports no reference code.
- F1: the resource server takes EdDSA and RS256 keys from the issuer's JWKS, refuses `none` and other algorithms, and applies the base window (300 seconds by default) with tolerance clamped to the window less the token's lifetime.
- F2: the client's protocol functions move to `client.ts`.
- F3: the client's base decisions, observed through a rewriting proxy (`proxy.ts`): no use of a first response without `mission_id` or with an altered confirmation, revocation of its tokens, `authorization_details` with `mission_expires_in`, the access-token `subject_token_type`, stopping on `mission_error`, an unknown refusal, `terminated` with any reason, and an unknown `mission_denial`.
- F4: resource-server refusals: sender constraint, audience and expiry before `mission_required`; learned non-active state; the earlier of `expires_at` and the window's end; an unboundable `Age`; the age bound applied without a cache of its own.
- F5: an auditor (`auditor.ts`) verifies an ended Mission's token as history and decides current state only by a Mission Record query.
- F6 (D1426): after the alias mapping changes, an existing Mission keeps its approved merchant at the resource, a refresh, an exchange and the record.
- Ledger `7bee0a776`: 14 base rows become tested and 2 partial, all on fixture evidence (`rs-fail-closed` returned to partial in `88567482c`, since no case skews the authorization server's clock); `base.approval.entry-within-request` cites the W1b alias test and F6.
- Results:
  - fixture: 91 tests, up from 72; every earlier title byte-identical;
  - 49 mutants, each killed by an assertion on the property (a fiftieth established no violation and was replaced); four were re-run independently;
  - ledger: 3,475 rows (1,903 tested, 457 partial, 1,112 todo, 3 blocked); gate: 0 open (base 71).
- Open for part C: window measurements on exchanged tokens, against the reference authorization server.

**W1a part C (cross-implementation, D1424, D1429), `88136eeb3..21d91c14a`.** Tests and ledger only; no reference, fixture or draft module changes.
- C1: the fixture's client, resource server and auditor run against the reference authorization server in its base-only configuration with Token Exchange (`base-only-independent.test.ts`, 38 tests): bounded-work Section 5.3 steps 1 to 6 under introspection and under local validation, R7 to R9, and the client's decisions on the reference's responses, some rewritten by a proxy. The run writes a transcript of 123 exchanges and a 15-row window table.
- C2, isolation: ending one Mission leaves another of the same client and subject, and an ordinary token at an ungoverned route, unaffected.
- C2, window (controlled clock), for the original token, an exchanged Bearer token and an exchanged DPoP-bound token, by configuration (D1435 call 7, D1438):
  - fresh introspection: refused at the ending instant;
  - cached introspection: relied on only within the response's age bound and the token's `exp`; a fresh response for another token that reports the ending refuses at once; an outage with nothing usable cached refuses; an authorization server clock behind the resource's ages each response it dates;
  - local validation, exact clock: accepted to the second before `exp` and refused at `exp`, at most 300 seconds after the ending; no `exp` falls after the Mission's `expires_at`; with no channel from the reference, the resource relies until `exp`;
  - local validation under clock error (D1438): no positive leeway past `exp`. The fixture reads the issuer's time as its clock plus the correction its synchronization supplies, counts the remaining uncertainty only toward refusal, and refuses every token when nothing bounds it. No token is accepted at or after its `exp`: corrected fast and slow clocks and a slow clock with only a 30-second bound refuse at `exp` or up to a second before; a fast clock with only a 30-second bound refuses 60 seconds early; an unbounded slow clock refuses from issuance. Before D1438, configured tolerance on an exact clock accepted past `expires_at`: for a 120-second Mission, by 28 seconds with 30 configured and by 179 with 280 (`3e169dd1d`).
- C3, authenticated resource metadata (D1422 item 6): `mission_required` true governs; false or omitted leaves the deployment's classification in force; metadata bound to another identifier establishes nothing.
- C4: no exchange response carries `refresh_token`: the designation, the delegated exchange, the ID-JAG, child creation and its recovery, carryover retrieval and the projection exchange.
- Ledger `21d91c14a`: 24 base rows gain cross-implementation witnesses; `window.rs-fail-closed` becomes tested (X17, X27); new row `base.governed.classification`, tested. `exchange.no-refresh-token`, `decision.history-not-current` and `exchange.subject-token-type` stay partial on owner calls (D1430).
- Results:
  - 47 mutants: 45 killed by an assertion on a status, challenge, claim value, member presence or phase; 2 equivalent (a `scope` added to a token response is rewritten by the outer response middleware); five were re-run independently;
  - combined head: tsc clean; 6,385 tests pass in 365 files;
  - ledger: 3,476 rows (1,907 tested, 455 partial, 1,111 todo, 3 blocked); gate: 0 open (base 72); with `base.token-exchange` claimed, 75 rows and 1 open (`no-refresh-token`).

**W1a review round (D1430, D1434), `bdd0c0af1..68e743822`.** A cold review of W1a at `21d91c14a` (no blocking defect; 4 should-fix, 6 nits), a cold re-review of the fixes (no blocking defect; 5 should-fix, 3 nits), and a final cold read of the re-review fixes (no blocking defect; 1 should-fix, 5 nits). Each fix ships with a test that fails on the old code.
- Registered-type applicability: an entry without `locations` applies by `resource`, exactly, only where its registration declares `resourceKeyed: true` (base subset condition 3, "its type defines how it applies"); otherwise it applies nowhere, and never under the `mission_resource_access` prefix or `//`-base rule. A first fix that made every such entry apply nowhere broke the reference's earlier resource-keyed types; the full suite caught it before any push.
- Approval: an entry with empty or absent `actions` is refused by the floor as unclassified; the approval page and the decision route read an absent member as one that may write (each answered 500; a test reaches both). The rotation review and the direct approval record are guarded the same way, by reading: over HTTP the direct record runs only after the floor refuses such an entry, and the rotation review is reachable in principle but has no test.
- Exchange order: the same-Mission exchange refuses the request's own targets (two targets, a repeated `resource` or `audience`) and malformed `authorization_details` at step 6, behind steps 1, 4 and 5, with codes unchanged. `audience` is repeatable for the exchange grant; every other exchange keeps the duplicate-parameter refusal, with the same code, though where several parameters repeat the `error_description` names only one.
- Status (`68e743822`): the audience-scoped Mission Status read view reads an entry of a registered type by its registration, as issuance and introspection do. Before, an entry whose type does not key it by `resource`, or a keyed entry under a prefix, appeared at an audience no token could carry it to.
- Fixture: the introspection cache bound is clamped to the acceptance window.
- Tests: the RC5 members asserted present; another sender constraint refused for a public client; each profile alone serves the same-Mission exchange at the token endpoint and is reported effective (D1429).
- Citations: `window.stop` drops the X13 kinds and the step 5 introspection case, and `non-active-no-reliance` drops X19, since each passes with the resource's Mission-state check deleted; `client-stops-on-mission-error` drops X12, which delivers no `mission_error`.
- Disclosed, not built: a compared type still derives by equality at approval (fails closed). Of the shared matcher's callers that pass no registrations: join-assertion enrollment (`join-assertion.ts`) still reads an entry by its `resource` without its registration (open); the delegation, continuation and carried-entry readers fail closed through the audiences retained at approval (by reading); the capability resolver, the approval floor's classification match, governed-policy removals, the `inheritedAudiences` readers of derived records and the cross-domain resource authorization server were not examined. The W1a claim is therefore base-only. Two readers of `actions` like those guarded above (`drawdown-approval-record.ts`, `expansion.ts`) read only consented entries and stay unguarded; a non-boolean `resourceKeyed` is not refused at configuration and fails closed.
- Results:
  - 12 mutants of the fixes, each killed by an assertion (two reverted crash fixes on the 500 the test asserts against); `68e743822` has a test and a mutant but no independent read;
  - final head: tsc and lint clean; the whole workspace passes (9,726 tests in 580 files; earlier counts covered the authorization server, core and demo packages); collect and the family checks pass; CI green;
  - ledger unchanged at 3,476 rows (1,907 tested, 455 partial, 1,111 todo, 3 blocked); gate: 0 open (base 72).
- The eight calls were ruled in D1435 (seven approved, 3, 6 and 7 with qualifications; call 2 held for a negative case, accepted in D1438); see the closeout below. They were: Expansion completion outside `no-refresh-token`; the entitlement clause of `decision.history-not-current`; a twin split of `exchange.subject-token-type`; `resourceKeyed` as a reference registration member; repeated targets answered at step 6, with `audience` repeatable for the grant; an absent `actions` read as write-bearing at approval; relying until `exp` recorded as the reference's window for a locally validating resource (no channel is wired); no `mission_denial` for a token reported inactive at introspection.

**W1a closeout (D1435 to D1439), `6bcf2749f..04ac0a071`.**
- Call 1: `exchange.no-refresh-token` is tested. The Expansion completion and its recovery are a creation path outside the row; their tests show the successor's first refresh token starting its own lineage under its own grant. The reference claims `base.token-exchange`: gate 75 rows, 0 open (72 without the claim).
- Call 2 (accepted, D1438): the negative case runs on the fixture resource's merchant admission, the list of merchants its configuration admits for the payment type: a policy independent of Mission state and of anything the authorization server holds (`d7bdaa757`). The resource has no policy-change interface; the test holds the list by reference and changes it while the Mission is active. With the Mission active, the resource withdraws its admission of the approved merchant. The token still verifies at the resource and through the auditor, which reads the Mission active; a refresh still issues; the payment is refused with `insufficient_scope` under both tokens; and the Mission Record, approved authority included, is unchanged. Restoring the admission accepts the same token. The mutant that drops the merchant check, so the approved entry alone admits, fails the test; a second mutant, copying the list at startup, also fails it, which shows the test depends on the policy being read at each payment. `decision.history-not-current` keeps its full observation, tested, and its note states the limits: the refusing party is the resource applying its own policy, the auditor reports state only, and the reference re-checks no entitlement at refresh or exchange in base-only. The split recorded in D1436 rested on a search that missed this policy; it is reverted and its twin row removed (D1437). No entitlement subsystem enters the reference.
- Call 3: `exchange.subject-token-type` keeps the general obligation, tested for the access token; `exchange.subject-token-type-designation` (todo) is gated on `core.delegation`.
- Call 4: a deployment-defined type whose `resourceKeyed` is not a boolean refuses construction.
- Call 6: one predicate, `isWriteBearing`, reads absent, empty or non-array `actions` as write-bearing at the approval page, the decision route, the rotation review, the direct approval rule and the drawdown consent. Witnesses approve with the Approver as the Subject, for absent and empty `actions`: the page withholds the cause; the decision route, the rotation review (reached over HTTP through a deferred Expansion) and the direct rule answer the distinct-Approver refusal. Only `[]` changes outcome (which refusal answers, what the page discloses, whether the deferral page renders); nothing is created either way. The drawdown action collector and the Expansion restriction check keep failing closed on absent `actions`.
- Call 7 (amended in D1438, `fb9b86d10`): the fixture applies no positive expiry leeway to a locally validated Mission token, and a positive tolerance is refused at construction. It validates against corrected time, counts the remaining uncertainty only toward refusal, and fails closed when nothing bounds it; the window bullets above give the measurements, for 300-second tokens and an earlier Mission expiry, original and exchanged, Bearer and DPoP-bound. `window.tolerance-clock-error-only` is tested. `window.rs-clock-tolerance` stays tested: its ceiling is met by zero, and the arithmetic of a positive tolerance against it is no longer exercised. Five mutants fail assertions: the pre-correction formula, a dropped uncertainty term, an ignored correction, an unbounded uncertainty read as zero, and the construction guard removed. Limitation: a resource whose clock errs beyond the bound its deployment declares still accepts late, which no fixture logic can detect.
- Advertisement gate (D1438, `ccfc63deb`): `scripts/check-advertisement-gate.mjs` runs as check (ac) of `check-family-manifest.mjs`, so the family-manifest workflow applies it on every push and pull request (no workflow file changes). It reads the reference's claims from `reference-claims.json`, which must map exactly the capabilities `MISSION_BASE_VERIFIED_CAPABILITIES` lists, each to a ledger capability that gates some row; `base-metadata.test.ts` checks the same mapping by import. Shown failing on a claims file without Token Exchange (drift), a misspelt claim, and a ledger with one exchange row partial, the last also through `check-family-manifest.mjs` (exit 1).
- Found, open (W3), all predating this branch; the first is W3's first investigation and blocks creation-path coverage if it reproduces (D1438):
  - the distinct-Approver check at the decision route and the rotation review reads the derived or successor entries, not the consented ceiling, so a Subject approving read-only authority with a write-bearing ceiling looks admitted, and a later drawdown would grant the write (found by reading; a targeted test settles it);
  - an Expansion successor entry with absent `actions` at a contracted resource answers 500 (`resource-contract-declarations.ts`), and with `[]` a contract reference attaches to an entry naming no action;
  - empty `actions` passes some collectors that refuse absent `actions` (drawdown, Expansion restriction, template and governed-policy approval), reachable only through a deployment-defined type whose comparison admits an empty-actions candidate.
- Unexamined readers, by owning stream: W3, the `inheritedAudiences` readers of derived records, governed-policy removals, the approval floor's classification match and the drawdown and Expansion action collectors; W4, the enrollment check at the MAS's Join Assertion endpoint (D1438), the cross-domain resource authorization server and the ICA ID-JAG's authority; W6 (proposed: no stream owns capability binding), the capability resolver.
- Results: 14 mutants of the closeout, each failing an assertion (the empty-actions halves, absent `actions` being already write-bearing; the merchant-check removal and the startup copy of the policy; the five clock mutants); the whole workspace passes at `04ac0a071` (9,738 tests in 581 files, 149 skipped); tsc and lint clean; collect and the family checks pass; the advertisement gate passes (base 75 rows, 0 open); ledger 3,478 rows (1,911 tested, 452 partial, 1,112 todo, 3 blocked); a narrow cold read of `68e743822..b091a8cb2` found no regression; the later closeout commits had no independent read; CI green.
- Conformance gate for the claimed configuration: of the 30 W1a rows, 22 are tested, 5 are gated on capabilities the reference does not claim, and 3 oblige specifications. Across all base rows under the claims, every applicable row of every role is tested.
- Ruled (D1438): call 2 closed on the resource's merchant admission; call 7 amended to the fixture correction above; empty `actions` at the collectors that refuse absent `actions` moves to W3; Join Assertion enrollment to W4.

**W2 slice 1 (conditional revocation, D1422 3b, D1426), `a0e4a3dea..8d58069d3`.**
- `a0e4a3dea` adds Status "Conditional Revocation", a conformance bullet and a history entry. There is no base edit and no new parameter or error code.
  - The JSON record representation carries a strong `ETag` over the committed state version and the exact body bytes. A signed response and any `DELETE` response carry none.
  - `If-Match` on `DELETE` is evaluated after the base's authentication and authorization checks, so 401, 403 and the uniform 404 come first.
  - The selected representation is the caller's own read view. A caller without read authorization matches only `*`, which keeps read and revoke authorization separate.
  - A false condition is 412 with the Mission unchanged, even when it has already ended. Comparison and revocation are atomic.
- Reference (`mission-record.ts`):
  - `4912c20f2`: the tag;
  - `8d6ca4b6e`: `If-Match`, with the revoke committed by compare-and-set at the tagged version;
  - `4067f5f78`: fixes an unconditional `DELETE` that lost a race to expiry, which answered 503 and now answers 204.
- Witnesses:
  - `1ebf51489` witnesses mixed authentication, refused `invalid_request` before any lookup;
  - `39e15ac14` witnesses Lifecycle `operation=revoke`, refused in the Mission Record configuration.
- Mutual-TLS operator `DELETE` is not built: the reference has no client-certificate source anywhere. Deferred (D1429): `status.lifecycle.client-id-mtls` is gated on `status.lifecycle-mtls-client-auth` and `status.lifecycle.operator-delete-mtls` on a new `status.record-mtls-client-auth`, both unclaimed and unsupported (`c13bee7dc`); the operator `DELETE` with HTTP Basic is the Stage 3 operator-authorization evidence.
- Ledger `8d58069d3`:
  - new capability `status.conditional-revocation`, with seven rows, all tested by 23 endpoint tests (D1426's six-state table included);
  - `status.auth.mixed-authentication-refused` becomes tested;
  - `status.lifecycle.revoke-operation-refused` becomes partial, because the legacy configuration still serves `revoke` until a later W2 slice retires it.
- Results:
  - 21 mutants, each killed by a status, state, header or event assertion; one was re-run independently;
  - the authorization-server suite passes, 4,946 tests;
  - ledger: 3,475 rows (1,889 tested, 463 partial, 1,120 todo, 3 blocked).

**W2 route retirement (D1440, D1441, D1443), slices 1 and 2, `488a091f1..c5aa9feef`.** Reference route, fixture, tests and ledger; no draft edit.
- `488a091f1` drops a stale "configured tolerance" from `base.window.rs-deadline`'s note (D1440).
- Fixture `nbf` (D1441, `151e20b37`): the fixture resource no longer passes `clockTolerance` to `jwtVerify`. It checks `exp` and `nbf` itself at corrected time, refusing before `nbf` plus the clock uncertainty, with a future-`nbf` regression test (RFC 7519, Section 4.1.5). Three mutants killed by assertions.
- Slice 1, non-owner signed reads (ruling A):
  - `f9cbd7472`: a client that is not the Mission's client reads it at the record endpoint only as the signed representation. It needs an endpoint token with `mission:read` whose record grant lists the requested audience, then `mayReadStatus` and `readCovers`. Join and provenance disclosure come from the Status POST's own helpers. Anything else gets the unknown-identifier 404.
  - `7e3173025`: the owner's signed read takes the same disclosure.
  - A two-server comparison against the Status POST (8 reader and audience cases across active, suspended and terminated) gives equal payloads, with one intended difference: an audience outside the reader's grant is 404 at the GET.
  - Ten mutants killed (D1442, D1443).
- `398fc5bcb` puts the record endpoint in the Status draft's processing order: the credential, then syntax, then the per-consumer limit (D1443).
- Slice 2, re-witnessing against a per-row disposition table of 147 rows (D1443):
  - SG rows cite the signed GET: Join Disclosure enrollment, the per-consumer limit, processing order, `sub` as the reader, and `authority_hash` disclosure (`0efb8580d`, `24211f5a6`, `8fea0240f`).
  - RV rows cite revocations only (`2cafa764b`, `44040b810`). An operator holding none of the Mission's tokens ends it by identifier with HTTP Basic alone; refresh and a narrowing exchange then refuse `revoked`, with the provider Grant removed, with its removal failing, and under a racing refresh. The Subject, the Approver, the Mission's client without exclusive control and another tenant's operator each get the unknown-identifier 404. Scheduled `on_expiry=revoke` is unchanged and observed by the owner's signed GET (`f6bb28c68`).
  - V rows: Lifecycle semantics on `suspend`, `resume` and `complete` (`206359111`, `923f5226c`, `45bd9a5fd`); development-GET observations on the signed GET, with the tracer and device-authorization test servers adopting a record policy (`5d1d21272`); ledger `682e32499` and `c5aa9feef`.
- Results:
  - 17 slice-2 mutants, each killed by an assertion: 7 on revocation, 3 on schedules, 7 on Lifecycle semantics;
  - full suite: 585 files and 9,759 tests pass. An earlier run under load timed out 10 tests in six files that slice 2 does not touch; those files pass alone (188 tests), and the rerun passes whole;
  - ledger: 3,478 rows (1,914 tested, 450 partial, 1,111 todo, 3 blocked).

**W2 route retirement slice 3 (D1441 B and C), `51d20b93d..ae86908c4`.** Demo, docs and tests; no reference or draft change, no ledger row.
- `51d20b93d`, `1818da874` add `demo/src/revocation-evidence.ts`: a record `DELETE`, then the Mission's signed representation read with the reader's own endpoint token, verified (issuer key, `typ`, issuer, the reader as `aud`, the request's nonce, the Mission identifier) and interpreted by the D1441 C table.
  - A 204 is never reported as a failed revocation, whatever the read returns.
  - A reader refused with an OAuth error, at the token endpoint or the read, lacks evidence authorization; a transport or server failure leaves evidence unavailable.
  - A lost response is "established" only on verified terminated evidence. A 412 leaves the Mission unchanged and reads nothing.
- `20ef56539`, `c532d64a9`: the shared demo composition (`composeStack` with the AS; the `as-native` target is unchanged until slice 6) adopts the record policy whole. `ap-agent`, whose registration already lists `client_credentials`, reads its own Missions; `demo-record-operator` ends them. `src/docs/record-policy-migration.md` records the matrix and `shared-demo-record-policy.test.ts` asserts each claim:
  - grants: a record token for `ap-agent` only, narrowed to `mission:read` when it asks for `mission:end` too; the lifecycle console, whose registration lacks the grant, is refused it;
  - Mission requests: `mission_expires_in` required beside `authorization_details`; the Mission Intent requirement unchanged;
  - discovery: the record endpoint and `mission_status_supported` replace `mission_bound_authorization_supported` and `mission_status_endpoint`; no Mission request member before or after (unverified configuration, legacy mode);
  - legacy routes: the Status POST 404, the development GET 404 for `svc:console`, which held its read, the Lifecycle `revoke` 400 on both routes; `suspend`, `resume` and `complete` kept; `ap-agent`'s JSON read;
  - revocation: the operator's `DELETE` (204), the client's 403, the operator's credential reading nothing (401), refresh then refused `revoked`; and both evidence failures confirmed as endings.
- `aa56b67aa`: the exhibit ends the successor with the operator's `DELETE` and reads `ap-agent`'s signed evidence.
- `ae86908c4` fixes a break that stopped `pnpm exhibit` at the cross-domain redemption (`origin principal mapping failed`): the composition's Resource AS mapping named `TOPOLOGY.issuers.as`, while the grant's `iss` and the Mission Subject's `iss` are the AS's own URL. The mapping line is the same on `main`; the break was present at `c5aa9feef`. `shared-demo-cross-domain.test.ts` redeems a grant in the composed stack. The exhibit now runs to "Exhibit complete": step 10e shows 204, the verified payload (terminated, revoked, `aud` `ap-agent`, its nonce) and "ending confirmed with signed evidence".
- `c8c66a3b6` corrects DEMO.md scenario 15 to the slice-2 test (the lifecycle credential completes the Mission).
- Results: 13 mutants, each killed by an assertion (among them the development GET or the Status POST served again under the policy, the mapping fix reverted, a refused reader reported unavailable, and the client granted `mission:end` with exclusive control); the full suite passes, 588 files and 9,781 tests.
- Open for the independent review: the demo console BFF's operator role transitions in process, `revoke` included, outside the record policy.

<details>
<summary>Coverage against main, per requirement</summary>

Every row tested on `main` (`ba869e3cc`) that is not tested on this branch, in the four drafts whose tested counts fell. A retired requirement names the ruling that retired it. A surviving requirement names its successor row and the stream that restores equivalent or stronger evidence.

**Status: 125 tested on main, 113 here**

| Row on main | Disposition | Successor on this branch | Stream |
|---|---|---|---|
| `status.read.unparseable-body-refused` | Survives as the body refusal of the signed read; its Lifecycle twin is unchanged and tested | `status.request.signed-read-malformed-refused`, partial | W2 |
| `status.request.form-post` | Retired: GET replaces the form POST (D1377) | `status.request.signed-read-get`, partial | W2 |
| `status.read.repeated-parameter-malformed` | Survives as the duplicate-field rule for the signed read | `status.request.signed-read-malformed-refused`, partial | W2 |
| `status.read.repeated-auth-parameter` | Survives | `status.auth.duplicate-auth-fields-refused`, todo | W2 |
| `status.request.nonce-syntax` | Survives with new syntax (`Mission-Nonce`) | `status.request.mission-nonce-syntax`, partial | W2 |
| `status.read.mission-status-scope` | Survives as the signed read's `mission:read` requirement at the record endpoint | `status.auth.signed-read-scope`, partial (the base record endpoint's `mission:read` rows are tested) | W2 |
| `status.request.private-key-jwt-params` | Retired: client authentication is not a read credential | `status.auth.client-authentication-not-read-credential`, partial | W2 |
| `status.metadata.status-auth-methods` | Retired with client authentication on the read | same, partial | W2 |
| `status.metadata.status-auth-methods-no-shared-secret` | Retired with client authentication on the read | same, partial | W2 |
| `status.metadata.status-assertion-algs` | Retired with client authentication on the read | same, partial | W2 |
| `status.metadata.status-endpoint` | Retired: signed GET at the record endpoint | `status.metadata.status-supported`, todo | W2 |
| `status.conformance.revoke-only-class` | Retired: Lifecycle `revoke` removed; revocation is the base DELETE | `status.lifecycle.revoke-operation-refused`, todo; `base.management.operator-delete`, tested | W2 |
| `status.lifecycle.revocation-means-client-auth` | Survives as the base operator DELETE | `base.management.operator-delete`, tested; `status.lifecycle.operator-delete-mtls`, todo | W2 |
| `status.lifecycle.mission-error-diagnostic` | Survives, split by refusal | `status.lifecycle.suspension-refusal-signal`, `completion-terminal-signal`, partial | W2 |
| `status.auth.client-no-shared-secret` | Same id, downgraded | partial | W2 |
| `status.idempotency.reason-aware-conflict` | Same id, downgraded | partial | W2 |
| `status.read.coverage-by-policy` | Same id, downgraded: only the fixture serves a signed GET | partial | W2 |

**Continuation: 13 tested on main, 11 here.** The five `continuation.async-transport.handle-*` and `self-dispatch-handle` rows are retired with the asynchronous delegation family (D1378). Their successor, `continuation.async-transport.mission-family-refused`, is tested.

**Issuance Grant: 3 tested on main, 0 here.** `effective-set-projection.refresh` and `refresh-token-not-consumed` are retired with the refresh family (D1378); their successors `issuance-grant.refresh.no-renewal-authority` (partial) and `transient-failure.grant-preserved` (todo) belong to W4. `effective-set-projection.mission-bound-fails-closed` keeps its id and is todo until direct MAS redemption exists (W4).

**Cross-Domain: 20 tested on main, 0 here.** The same 20 ids survive, partial: the text specifies the carrying token, and the reference still issues ID-JAG. All 20 belong to W4.

</details>

## Stage 2 final round (D1417)

D1417 accepted the Stage 2 architecture and set one final correction round. This round follows its order: ledger and expiry tests, internal approval state, the binding's metadata trigger, recovery codes, handoff precedence, then integrated verification with mutants on the combined head and an independent review. It adds no OAuth parameter, grant type or discovery member, and the base stays at 1,787 lines.

### Steps

1. **P0: ledger applicability and expiry tests.**
   - The two generalized gating rows are split by the path they cover (`3b217e9f8`):
     - the ended refusal at refresh and the authorization code (unconditional), at a renewal grant, and at a grant for another client;
     - the original expiry under refresh (`any_of` continuing refusals or derivation limits), at a renewal grant, and at a grant for another client.
   - Controlled-clock tests show that a continuing refusal preserves the credential, neither shortens nor extends its expiry, allows a retry before it, refuses one after it, and survives repeated refusals. They cover:
     - refresh under suspension and under an exhausted derivation limit (`24d9599af`, `29823d035`);
     - child-bound and Dispatch Handoff grants (`24d9599af`, `29823d035`);
     - the fixture's renewal grant (`fdae4b8f4`).
2. **Internal approval state (call 2).**
   - The record read is one projection, `recordReadBody` (`47105989a`). It carries `approval_event_id` only where Commitments is implemented and the reader is authorized for it, and never carries a proposal member.
   - The internal transaction identifier and proposal state stay, with their roughly 180 references.
   - The base-only configuration refuses to start with the cross-organization chain or Join Assertions, since both carry Commitments' `authority_hash` (`c48c5c658`).
3. **Metadata trigger (call 5).** "An authorization server implementing this document MUST include at least one supported authorization details type in its `authorization_details_types_supported` metadata" (`a70e50279`), now with a ledger row.
4. **Recovery codes (call 4).** A child creation's recovery that delivers nothing, and carryover retrieval by another client, answer `invalid_request` with neither Mission member (`72330888b`; Child Delegation `9cea33ad4`). This supersedes D1383's `invalid_grant` expectations. An ended recorded child still gets its `mission_error`.
5. **Handoff precedence (call 8).**
   - The redemption reads the instance's state after validating the grant and its presenter, and before taking the grant (`b3b38d8ac`). Template states the precedence (`64af1dba6`).
   - A consumed grant, or one another redemption holds unconfirmed, is never refused as usable (`2c07e9194`).
   - The atomic single-use reservation and the release-time revocation check are unchanged.

   | Condition | Response |
   |---|---|
   | Invalid, expired or wrongly presented grant, or a failed DPoP proof | its credential error, no Mission member, under an ended or suspended instance |
   | Validly presented grant, ended instance (consumed or not) | `invalid_grant` + `mission_error` |
   | Unconsumed grant, suspended instance | `mission_refused` + `mission_refusal`, grant still redeemable |
   | Consumed or held grant, instance not ended | `invalid_grant`, no Mission member |
   | Valid grant, active instance | redemption |

### Calls to confirm

1. **A consumed handoff under an ended instance** gets `invalid_grant` with `mission_error`. The table does not name this case. I read it as "validly presented, ended Mission", since state is checked before consumption, and the reviewer agrees. The base gives neither member for a used renewal grant or a replaced refresh token, so the family answers a used credential under an ended Mission two ways. Recommended: keep Template's answer.
2. **Base-only refuses the cross-organization chain and Join Assertions.** This goes beyond call 2's wording, but both carry `authority_hash` on the wire. Containment Evidence still computes `authority_hash` under base-only; it stays in the issuer's store and no route serves it. Recommended: keep the refusals and leave containment as is.
3. **Limits of the refresh expiry row.**
   - The refresh token's `exp` is its Mission's `expires_at` at issuance, so the refusal after it cannot be told apart from the Mission's own expiry; "not extended" rests on the stored `exp`.
   - No path lifts a derivation limit, so that retry uses a direct store write.
   - Recommended: accept as tested.
4. **Call 2 has no ledger row.** No draft requires the conditional projection: Commitments only says the record read MAY carry `approval_event_id`. Regression tests in `base-only.test.ts` cover it. Recommended: accept.
5. **A missing DPoP proof at handoff redemption** answers `invalid_request`. Child Delegation says `invalid_dpop_proof` for a missing required proof. This predates the round. Recommended: align it after Stage 2.
6. **First issuance on a grant presented again.** I read the P0's "presented-again grants" as child-bound and Dispatch Handoff grants presented again, which are tested. The base's rows for a device code or deferral code presented again (`base.gating.represented-grant-unconsumed`, partial; `-protocol-rules` and `-single-issuance`, todo) are gated on those opt-in creation paths, which no advertised member claims. Recommended: leave them to those paths' own rounds.

### Independent review

An independent reviewer read `4532c874a..42d134079` against D1417.
- **Confirmed:**
  - calls 1, 2, 4, 5 and 8 and the P0 carried out;
  - the refusal codes match RFC 6749, 7523, 8693 and 9449 as cited;
  - the redemption order matches call 8;
  - `recordReadBody` correct;
  - no wire surface where a base-only server emits a Commitments or Derivation member.
- **Blocking, fixed:**
  - Finding 1: a grant another redemption held unconfirmed got `mission_refused` under a suspended instance, though that redemption could still consume it. It now gets `invalid_grant`, as the reservation path answers it (`2c07e9194`), with a test and a mutant.
  - Finding 2: the credential-errors row claimed both instance states for every failure. The test now runs each failure under both (`2c07e9194`, `e02d550bd`).
- **Nonblocking, fixed:**
  - the metadata rule's row;
  - three refusals before the lapsing grants' expiry;
  - the lifted-limit retry;
  - the recovery row's note;
  - Document History in Template, Child Delegation and the OAuth binding (`6f4bf8d02`).
- **Nonblocking, open:**
  - calls 1, 2 and 5 above;
  - Template's numbered steps read correctly only through the precedence paragraph;
  - the unconditional refresh row would not apply to a base server that issues no refresh tokens.

### Mutants on the combined head

A verifier re-ran this round's, round 4's and the fixture's mutants at `42d134079`: 71 runs, all target files passing unmutated first.
- 64 were killed on an assertion.
- The governed-client mutants B1 and B1b, and Q3, survive, masked by the redundant intake check B1c. With that check relaxed, each fails its test (B1 at `base-only.test.ts:771`, B1b at `:786`).
- E2 and one K2 variant are inert, as before.
- N2 is killed by the client's own refusal ("Unconfirmed Mission response"), which is the wrong answer it induces.
- Q4 threw a `SqliteError` before any assertion. The test now asserts the schema after the open (`466343cb6`), and Q4 fails on that assertion.
- At the final head `256b2980e`, the call-8 and expiry mutants ran again, since Finding 1's fix rewrote the gate:
  - H1 to H7, a new H8 (the held check reading only consumed grants), K1, K1b, the destroy variant of K2, C1, C2, D1 and D2 are each killed on an assertion. H1 now fails on the new ended-instance DPoP case.
  - H1, H2 and H6 were adapted to the rewritten block.
  - K2's consume variant stays inert.

### Verification

With the CI-pinned OpenFGA image running live:
- the full suite at `e02d550bd`: 571 files, 9,562 passed, 0 failed, 149 skipped, run with four workers. An earlier run at full parallelism, under a load average near 50 from other work on the machine, timed out in eight files with no assertion failure;
- the evals (100% containment), lint, the workspace typecheck and the authorization server's typecheck pass at `e02d550bd`;
- at `256b2980e`, which changes one ledger observation only:
  - the collect check: 3,467 rows (1,878 tested, 463 partial, 1,123 todo, 3 blocked), no missing test;
  - the eighteen check scripts and `check-spec-versions` pass;
  - the per-flag gate, with the three verified capabilities claimed: 0 open applicable rows for every advertised member (base 70 MUST and stated rows, Intent 38, Approval Ceremony 36, Commitments 20, Derivation 14, Binding Profile 9);
- every touched draft builds with no unresolved citation.

The builders ran their suites with their own live OpenFGA. The mutant verifier ran at `42d134079` in its own worktree; the call-8 and expiry mutants ran again at `256b2980e`.

## Stage 2 round 4 (D1415)

D1415 decided the ten round-3 calls and set eight steps and the Stage 2 exit criteria. It partly reverses D1368 and revises the discovery semantics. It adds no OAuth parameter, grant type or discovery member.

### Steps

1. **Registry simplifications A, B and C.**
   - **Base** (`096f7e7a5`):
     - **A** (reverses part of D1368): the resource server's `mission_error` and `mission_refusal` challenge attributes are removed. The authorization server keeps both, and `mission_refused`. The resource server keeps `invalid_token`, `insufficient_scope` and `mission_denial` (RFC 6750 Section 3.1). A new registry holds the `mission_denial` values `mission_required`, `insufficient_authority` and `constraint_unrecognized`.
     - **B**: one gating clause covers every grant type other than Token Exchange. The base keeps the rule that a continuing refusal preserves an otherwise usable grant.
     - **C**: registry fields that cannot vary are dropped. The Refusal Reasons registry is the single source of `mission_refusal` values.
   - **Companions** (`8c36e4795`, `4cd7255d3`, `87740e607`, `f36f22839`): Status takes the refresh ordering against suspension, and the companions' IANA tables follow.
2. **Discovery** (base `cf79311b8`; Binding Profile `a2e927469`; OAuth binding `6b782b39c`; Status `4eb9d7974`; Intent `79ef14162`).
   - `mission_supported` means the authorization server accepts base-only Mission requests. Each extension and profile declares itself through its own member.
   - The main server, both demo clients and the fixture follow the deployment table, with one test per row in each.
3. **Base-only configuration** (`caab358bf` to `ea0ace7e6`).
   - A `missionLayers` option, `base-only`, runs the whole lifecycle from ordinary OAuth parameters plus `mission_expires_in` and `authorization_details`. No Intent member appears in any request, response, claim, introspection response or record.
   - The record's Intent is optional and read in one place. The default `intent-required` configuration is exactly as strict, shown by a test and a mutant.
4. **Continuation under `none`** (`034af408f`).
   - The spec bounds every continued credential by its originating Mission token and each credential in its chain. An issuer that cannot establish that refuses.
   - The reference refuses Continuation for a `none` Mission (`e13cdbfba`), since its chains root at approval with no originating token. See call 4.
5. **Replay expiry and error codes.**
   - A replay through a later grant never returns a token that outlasts that grant: spec `90d5fc529`, reference `67ed6b8d9`.
   - Refusal codes: `invalid_grant` for a JWT-bearer grant (RFC 7523 Section 3.1), `invalid_request` at Token Exchange (RFC 8693 Section 2.2.2). An ended Mission still gets `mission_error` first.
6. **Device, Architecture, clock.**
   - Device Authorization references the base directly (`3817241ae`).
   - Architecture follows the Issuance Grant's mandatory state checks (`23d5eed6a`).
   - The flaky real-clock assertion is fixed.
7. **Ledger, diagram and examples.** The ledger follows every change. The Architecture diagram is corrected. No example contradicts the revised discovery.

Base: 1,787 lines (round 3: 1,821). The simplifications removed 54 lines; the denial registry (+9) and discovery (+11) added some back.

### Stage 2 exit criteria

| Configuration | Demonstrated by |
|---|---|
| Base-only reference server | `base-only.test.ts`: the base-only configuration over HTTP, through ending by `DELETE` and RFC 7009, `none`, and Token Exchange, with no layer member anywhere |
| Binding Profile configuration | The deployment-row metadata tests, `minimal-baseline-config`, the issuance-only candidate witnesses, and the fixture's profile runs |
| Independent external-extension fixture | `renewal.test.ts` "an external specification builds on the base through its extension points alone…": a signed instruction as a request parameter, preserved as a record member with the decision; a workload-assertion renewal grant; ending on withdrawal; no member of our layers in any response. The fixture imports none of our code. |

All three configurations run in the test suite. Limits:
- The advertising base-only server covers the `refresh` form. Configurations that reach `none` or enable Token Exchange withhold `mission_supported` under the verification gates (call 2 of D1412).
- A demo client now runs the base-only lifecycle against a real base-only server (`issuance-only-base-only.test.ts`).
- The fixture's external profile advertises its own example member, so discovery row 5 also runs on a real server.
- The fixture's record members (`decision`, `cause`) are its own and unregistered.

If these limits are acceptable, Stage 2's exit criteria are met. Stage 2 is complete on your word, once you decide calls 1 to 4 below.

### Calls to confirm

Each call carries a recommendation.

1. **Simplification B widens two rules.** Recommended: keep both.
   - The gating codes apply at every grant type other than Token Exchange, so renewal grants and direct grants at other issuers gain a base code.
   - "It MUST leave an otherwise usable grant with its original expiry" covers every `mission_refused` refusal, refresh included. No test observes the expiry.
2. **Base-only still records two internal members.**
   - Under `base-only`, the server no longer computes or persists the Commitments anchors. It still records `approval_event_id`, which keys idempotency in about 180 places, and `proposed_authority`, internally and never emitted.
   - Recommended for the next round: keep the key in an internal column and make the record member optional, present only where Commitments is implemented.
3. **Continuation under `none`.** The reference refuses, which the spec allows. Carrying the bound would mean rooting each chain at a Token Exchange that presents the Mission access token and storing its `exp`. Recommended: accept the refusal for now.
4. **Remaining recovery codes.** Child-creation recovery (key mismatch, child not found) and carryover retrieval (`unauthorized`) still answer `invalid_grant` at Token Exchange, pinned by D1383 tests. The Expansion paths are aligned. Recommended: align these to `invalid_request` next round.
5. **The OAuth binding's MUST trigger.** "An AS that advertises support for this document" now names its members (`mission_binding_profile_supported` or `mission_supported`). Recommended: keep, as a clarification.
6. **A suspended `none` Mission at Continuation** answers `unauthorized_client` with `mission_refusal: suspended`, as the Continuation draft prescribes, not `mission_refused`. Recommended: keep the draft's code.
7. **The fixture's external configuration.** It requires the signed input of one client by registration, so the server advertises `mission_supported` truthfully. Recommended: keep.
8. **Handoff after the instance ends.** A consumed handoff grant on an ended instance answers "already redeemed" without `mission_error`, because single use is checked before state. This predates the round. Recommended: put Mission state first next round.
9. **Base size: 1,787 lines.** This is 11 lines over the 1,776 target; the round's discovery and denial-registry text accounts for 20. Recommended: accept it.

### Independent review

An independent reviewer read the round (`09d784b3a..7384e3b1d`).
- It confirmed:
  - calls 1 to 10 carried out;
  - no challenge attribute left in any resource server or spec;
  - the denial values registered;
  - the continuing-refusal invariant kept in the base;
  - Status owning the suspension ordering;
  - D1415 recording the reversal and the discovery semantics;
  - every server, client and fixture following the deployment table;
  - base-only completing with no layer member on the wire;
  - the Intent-required configuration as strict as before.
- **Blocking, fixed** (`4f09f4237`, `0b426f9c7`): under `intent-optional`, a Mission-governed client could drop its Intent, which the OAuth binding forbids. It is now refused under every configuration.
- **Should-fix:**
  - Fixed:
    - S1, Expansion recovery codes;
    - S2, Mission state before the `none` refusal at Continuation;
    - S3, discovery row 5 on a real server;
    - S4, a demo client against a real base-only server;
    - S5 and S6, ledger overclaims;
    - S7, anchors no longer persisted under base-only, apart from call 2.
  - Each fix comes with a test and a mutant. The ledger nits are fixed too.
- **Nits:** all fixed, including precedence wording, the Binding Profile's discovery list, the state-registration refusal value, `confirmBaseMission` for a `none` Mission, and witness placement.

### Verification

At `4532c874a`, with the CI-pinned OpenFGA image running live:
- the full suite: 568 files, 9,542 passed, 0 failed, 149 skipped;
- the collect check: 3,458 rows (1,866 tested, 466 partial, 1,123 todo, 3 blocked), no missing test;
- the per-flag gate, with the three verified capabilities claimed: 0 open applicable rows for every advertised member (base 68 MUST and stated rows, Intent 38, Approval Ceremony 36, Commitments 20, Derivation 14, Binding Profile 9);
- the evals (100% containment), the eighteen check scripts, `check-spec-versions`, lint, the workspace typecheck and the authorization server's typecheck pass;
- every touched draft builds with no new unresolved citation.

Disclosures:
- Each builder ran its suites with its own live OpenFGA. Their mutants ran on their own branches.
- Some builder runs overlapped and timed out on fixed ports; every affected file passed alone, and the integrated run above is clean.

## Stage 2 round 3 (D1413)

D1413 decided the nine round-2 calls, amended 3 and 8, and added a consistency pass over the companions. It sets nine steps; this round completes 1 to 5, reports on 6 and 8 for decision, and leaves 7 as a design for decision. It adds no OAuth parameter, grant type or metadata member.

### Steps

1. **Client-wide termination (call 2).**
   - **Base** (`64f4d902a`): a client-wide `DELETE` needs the policy under which an ending authorization holds client-wide, whatever the renewal form. The Operator condition is unchanged.
   - **Main server** (`9436f4450`): `exclusiveControl` is checked at each request for every form, so withdrawing it takes effect (call 1).
   - **Fixture** (`8853a3804`): the same, with the resource owner's token still ending the Mission.
2. **MAS renewal (call 3).** Issuance Grant (`c26dcb7f4`):
   - Its `none` refusal and error-table entry are removed.
   - Its Renewal section says a Mission whose grants a MAS mints renews in the base's `grant` form: the recorded client's authentication is the renewal authorization, and the minting holder proof is the holder verification.
   - A MAS gives such a Mission no other form, so the base's prohibition of direct grants under `none` holds by construction.
3. **Successor authorization (call 8).** Base (`fae975b6d`) states one rule per form:
   - `refresh` only where the authorization server decides to issue that client refresh tokens (RFC 9700 Section 4.14.2) and, after a non-`refresh` predecessor, only under an independent authorization;
   - `grant` only under a renewal authorization recorded for the successor;
   - `none` only where its client can end it.

   The main server has no `grant` form. Every transition in the direction's table that can arise there has a test, listed in `3243ae91d`.
4. **Companion consistency (P0).**
   - A sweep found no companion that intentionally requires `refresh`, so each now defers to the base's form. Fourteen documents changed: Template, AAM, Expansion, Progressive, Child Delegation, Device Authorization, Intent, Binding Profile, Architecture, Mission Authority Server, Security Model, Continuation, Status and the OAuth binding (`872a3d351` to `6f95ec7fd`).
   - Recovery passages now say that, under another form, a retry replays the recorded first delivery while a token could issue, and otherwise is refused; it never mints a replacement or refresh token.
   - The OAuth binding stays form-neutral.
   - Child Delegation documents call 7: under `none`, a Child Mission lives no longer than its child grant, and the grant is re-minted only before the child's first redemption. The main server now enforces that (`4a1d4564c`).
5. **Grant-expiry chain (P1).** One end-to-end test on the Dispatch Handoff path under `none` (`b85014dfb`, `558c2570a`). It proves redeemed token <= handoff grant <= subject token <= Mission expiry, with a redemption a second before the grant expires and a refusal a second after. No base paragraph was added.
6. **Registry review.** See call 1 below.
7. **Base-only configuration.** Not implemented; see call 3.
8. **Discovery and the diagram.**
   - Discovery: see call 2.
   - The Architecture diagram above is corrected: Derivation is optional for the Binding Profile, and Intent and Derivation depend only on the Commitment construction scope.
9. **Verification and independent review:** below.

Base: 1,821 lines (+10 this round: calls 2 and 8, and the own-client operator sentence). The registry review shows how to get under the target (call 1).

### Calls to confirm

Each call carries a recommendation.

1. **Registry simplifications (step 6).** Recommended: apply C and B next round, which reopen no ruling; decide on A, which reopens D1368. Register the `mission_denial` values either way.

   **Scope.** An independent reviewer read every IANA registry and OAuth registration the base makes, and grepped the family for each one.

   **Kept as necessary:**
   - `mission_expires_in`, `mission_id`, `mission_expires_at`, `mission_error`;
   - `mission_refused` and `mission_refusal`: a base-only client must know to keep its grant when an extended server refuses (D1371);
   - the `mission` claim and introspection member;
   - `mission_supported` and `mission_record_endpoint` (D1368), and `mission_required`;
   - the Lifecycle States, Termination Reasons, Members and Refusal Reasons registries;
   - `mission_denial`, and the scopes `mission:read` and `mission:end`.

   **Gap.** `mission_denial` values are not registered, although two documents define them.

   **Simplifications, ranked.** Together they would bring the base to about 1,760 lines, under the 1,776 target.

   - **A. Remove the resource server's `mission_error` and `mission_refusal` challenge attributes; keep `mission_denial`. About −35 lines.**
     - Both are advisory: the client must still confirm with the authorization server.
     - A server may add them only from an authenticated authorization-server response, so most never send them.
     - No companion depends on them.
     - Loss: one extra round trip.
     - Reopens D1368's challenge attributes. Retires one partial row and rewords another; two fixture test lines change.
   - **B. Move duties that matter only once a companion registers a state into that companion. About −12 lines.**
     - Moves the ordering of a refresh against entry into a registered state.
     - Folds the JWT-bearer special case in Grants for Another Client into one gating clause.
     - No wire change and no ruling reopened. The base keeps "a `mission_refused` refusal never consumes the grant".
     - Three rows move to Status.
   - **C. Drop registry fields that cannot vary or that record a fact twice. About −11 lines.**
     - Drop `Terminal` from Lifecycle States and `Members` from Termination Reasons.
     - Make the Refusal Reasons registry the single source of `mission_refusal` values.
     - Delete the IANA preamble that frames the base by a family document.
     - No wire change and no ruling reopened, but the IANA tables in Status, Expansion and Child Delegation change.

   **Recommendation.**
   - Apply C and B next round: no ruling is reopened.
   - Decide on A: it covers most of the overage, but reopens D1368.
   - Register `mission_denial` values, a gap even if nothing else changes.

2. **Discovery (step 8).** Recommended: give `mission_supported` the meaning below. It adds no member, and it ties the main server's advertisement to the base-only configuration.

   **Gap.**
   - `mission_supported` says only that the authorization server implements the base. A server can still require an extension, such as an Intent, and refuse every request that uses the base alone.
   - A client that knows only the base cannot tell such a server from one that accepts base-only work.
   - The base already covers the client's side: a client confirms each extension it requires on the token response (Extension Points).

   **Constraints.**
   - No new OAuth parameter, grant type or metadata member (client metadata included).
   - No per-capability "required" flags.
   - Prefer client registration to `error_description`.

   **Recommended change, one base sentence pair in Authorization Server Metadata:**

   > `mission_supported`: `true` declares that the authorization server implements this document and accepts a Mission request that uses only this document's members from a client it has authorized for Missions. An authorization server that requires an extension for every Mission does not advertise `true`; it advertises that extension's member or a profile's member, such as one stating that the profile applies to every Mission. A requirement that applies only to some clients is part of their registration, and the authorization server refuses a request that does not meet it as that extension specifies, never relying on `error_description`.

   **What it means.**
   - One reading of each existing member, and no new flag.
   - A base-only client checks `mission_supported`.
   - A profile client checks its profile's member. The Binding Profile's member already says it applies to every Mission.
   - A per-client requirement travels with the registration, where client-specific policy already lives (RFC 7591 registration or out-of-band agreement).

   **Consequence for the reference.**
   - The main server advertises `mission_supported` only where it accepts base-only requests.
   - That ties discovery to step 7's base-only configuration. Where the server requires an Intent for every Mission, it withholds `mission_supported` and advertises the layer members. This keeps call 9's rule: discovery is withheld until the requirements are demonstrated.

   **Alternative.** Leave `mission_supported` meaning "implements this document" and state in Extension Points that a client learns mandatory extensions only from its registration. This is weaker, since a client with no registration relationship learns nothing from discovery.

3. **Base-only configuration (step 7), not implemented.** The main server builds the Intent into every Mission request, record (about 180 reads), approval page and first token response. Recommended for next round: make the record's Intent optional for a base-only Mission.
   - Alternatively, the smallest diff builds an Intent the client never sent, from the `authorization_details`, inside the authorization server. It is contained, but it would put our Intent layer into every base-only Mission, against the architectural test.
4. **Continuation under `none`.** Session-anchored rooting and the ID-JAG hop chain can issue past a `none` Mission's tokens: the chain is clamped to `expires_at` and the presented assertion, not to a Mission token. Recommended: state `refresh` as Continuation's requirement for session-anchored rooting, or bound the chain by the Mission token under `none`. Both change MUSTs in Rooting and Lifetime.
5. **Own-client operator (the review's S1).** Recommended: keep. I extended call 2 to the Operator condition: the Mission's own client ending it by client authentication now needs the same exclusive-control policy. Other operators are unchanged.
6. **Replay semantics.** Recommended: keep.
   - Template and Child Delegation now say a replay consumes the presented grant and counts no derivation.
   - Each replay sentence now states its conditions: an unexpired token, an active Mission, the presenter's key, and authority within what it may carry.
7. **Refusal codes in the replay sentences.** The companions say "is otherwise refused" without a code; the reference answers `invalid_grant`. Recommended: name `invalid_grant` next round.
8. **Device Authorization's base reference.** Device cites the base's creation-path rule through the OAuth binding, since it has no base reference. Recommended: add the reference.
9. **Architecture and the Issuance Grant (predates this round).** Architecture still describes a consuming AS without a Mission-state integration that redeems within 300 seconds. The Issuance Grant says such an AS "MUST NOT issue from the grant". Recommended: align Architecture next round.
10. **Base size.** The base is at 1,821 lines (+10 this round: 7 for calls 2 and 8, and 3 for the own-client operator sentence). Recommended: take B and C from call 1.

### Independent review

An independent reviewer read the round (`d8c118a62..46a45952e`).
- It confirmed:
  - calls 2 and 8;
  - the refresh sweep complete, apart from nits;
  - no conditional rule turned unconditional and no MUST weakened;
  - client-wide `DELETE` refused without exclusive control in both implementations, with withdrawal respected and operators preserved;
  - the grant-expiry chain test complete.
- It found one blocking issue: the Issuance Grant did not say how a MAS meets the base's ending-authorization condition for the `grant` form. Fixed in `ff7b7a67d`.
- Should-fix, fixed:
  - S1, the Mission's own client's client-authenticated `DELETE`: `56dabda68`;
  - S2, the carryover re-mint path: the builder's follow-up;
  - S3 and S4, replay semantics and conditions: `ef96d0e4b`;
  - S5 and S6, ledger observations and witnesses: `20c38cc75`.
- Disclosed instead: S7, Architecture against the Issuance Grant, which predates this round (call 9).
- Nits:
  - Fixed: two history bullets and a stale test tag.
  - Left: history entries in Child Delegation, Issuance Grant, Device Authorization and Intent; the Intent and Approval examples lacking a `refresh` note.
  - The Child Delegation text says `none` where the code refuses any non-`refresh` form; the two are equivalent here, since the server has no `grant` form.

### Verification

At `09d784b3a`, with the CI-pinned OpenFGA image running live:
- the full suite: 564 files, 9,502 passed, 0 failed, 149 skipped;
- the collect check: 3,455 rows (1,862 tested, 466 partial, 1,124 todo, 3 blocked), no missing test;
- the per-flag gate, with the three verified capabilities claimed: 0 open applicable rows for every advertised member (base 67 MUST and stated rows);
- the evals (100% containment), the eighteen check scripts, `check-spec-versions`, lint, the workspace typecheck and the authorization server's typecheck pass;
- every touched draft builds with no new unresolved citation and no BCP 14 keyword change. Two build warnings predate this round: Status splits two RFC 9111 cross-references across lines, and Continuation lists RFC 6749 without citing it.

Disclosures:
- Mutants ran on the builders' branches, and every builder suite ran with OpenFGA live.
- One existing test in `renewal-successors.test.ts` asserts an `expires_in` that depends on a real-clock second boundary. It failed once under load ("expected 239 to be 240") and passed on rerun; it needs the controlled clock.
- The base-only configuration is not implemented (call 3).

## Stage 2 round 2 (D1411)

D1411 decided the eleven round-1 calls and amended calls 3, 6 and 7. This round carries them out in the order D1411 set. It adds no OAuth parameter, grant type or metadata member.

### Spec

1. **Termination (calls 3 and 6)**, `b30b5bf5e`.
   - The ending authorization holds only for a token issued to the client for the Mission's resource owner. It holds client-wide only where an explicit policy of the authorization server establishes that the client alone holds its credentials and may end the Missions of every resource owner it serves.
   - Confidential client authentication (RFC 6749 Section 2.1) does not establish that.
   - The client must already be able to exercise the authorization by a mechanism authorized for it, and creating the Mission authorizes none.
2. **No direct grant from a `none` Mission (call 9)**, `8afecf23a`.
   - The base's `none` bullet now forbids direct grants from the record.
   - The Issuance Grant refuses the request with `invalid_request`, after the requester is authenticated as the recorded client; anyone else gets `not_found`.
   - A carrying token by Token Exchange stays allowed.
3. **Missions created from another (call 7)**, `0e957bc2b`.
   - A successor or a child has its own lineage and ending authorization, and the creating path decides its form for that Mission's client.
   - A successor keeps its predecessor's renewal constraints and renews where the predecessor did not only under an authorization the path requires independently.
   - No Mission receives another's renewal authorization.
4. **Composition wording (call 11)**, `60629b021`.
5. **Review fixes**: `a3ad6ff0d` (the resource-owner condition leads its sentence; RFC 6749 Section 2.3), `bce2bc152` and `3963d1669` (the successor paragraph without undefined terms; a template instance is not created from another Mission), and `d8021aa2c` (under `none`, a credential from a grant for another client expires no later than the grant). Commitments and the Approval Ceremony now say that Mission-Bound Authorization for OAuth 2.0 builds on their definitions, and that a Mission created under either alone does not conform to it.

The base grows from 1,794 to 1,811 lines (+17): the termination text adds 4, the `none` bullet 0, the successor paragraph with its history line 10, and the review fixes 3. D1411 accepted the round-1 count and kept the minimum-core objective; this round's growth is the text it asked for.

### Reference behaviour

- **Main authorization server**: `bece32e3c` to `51823fbea`, `abfb35588`, `e84e0222b` to `fe55fffa2`, `218665900` to `89a6ceff7`.
  - A client gets `none` only where the Mission Record policy names it with `mission:end` and `exclusiveControl` (the deployment's statement of exclusive control), and its own registration lists the client credentials grant. The breadth is recorded at creation and read at `DELETE`; the mechanism is read at each request, so withdrawing it restores nothing.
  - The server cannot exercise a resource-owner-bound authorization, so without the policy a client issued no refresh tokens is refused `unauthorized_client`.
  - Nothing adds a grant type or scope any more: neither the round-1 injection nor the older one for policy clients. A policy entry whose registration lacks the grant fails at build, and `ap-agent` and `ledger-reconciler` list it in `src/config/clients.json`.
  - Every creation path decides its own Mission's form: approval (code, device, deferred), Expansion and drawdown successors, child and carryover, template dispatch (the instance's Agent), and governed activation. A successor of `none` is `none` if eligible and otherwise refused, never `refresh`.
  - A `none` Mission's first response is claimed atomically; its count is fenced on the claim, so concurrent or slow presentations (child grant, Dispatch Handoff, self-dispatch, Dispatches to another Dispatcher, successor mints) mint once and the rest replay that response or are refused. A lost first response is recovered by the replay.
  - Under `none`, a token from a child grant or a handoff grant expires no later than the grant, which limits a `none` child's working life to the grant's (at most 300 seconds).
  - The advertisement gate reads the same inputs as creation.
- **Independent fixture**: `4668649c0`, `fcee4e39c`, `85cb24076`, `4443453cd` (only an entitled client mints at the handoff issuer).
  - The ending authorization is resource-owner-bound unless an explicit client-wide policy is recorded at creation.
  - Two resource owners on one confidential client, registration withdrawal, and credential rotation.
  - `mission_refused` at a renewal under a suspension, leaving the assertion usable.
  - A holder-bound assertion that needs a DPoP proof before any Mission diagnostic.
  - Opaque-token introspection `exp` within `expires_at`.
  - The handoff fixture: no direct grant for a `none` Mission, and a carrying token that still works.
- **Ledger**: `988a5b993`, `3df87b48e`, `d2897ba86`, `4879f3da5`, `d3f0eff27`, `f75a8bde0`, `d8c118a62`.

### Calls to confirm

Each call carries a recommendation.

1. **After a termination mechanism is withdrawn.** Recommended: the base adds nothing.
   - Both implementations fix the breadth at creation and read the mechanism at each request. A client whose mechanism is withdrawn can no longer end its `none` Mission; the operator, the resource owner and expiry still can.
   - The base states the guarantee at creation and leaves its realization to the deployment, as D1411 asks.
2. **Management's Client-wide condition.** Recommended for the next round: require the same exclusive-control policy for a client-wide `DELETE`.
   - Client-wide is met by any explicit grant on the client's own Missions. Lifecycle requires a policy establishing exclusive control for a client-wide ending authorization.
   - This tightens D1368's endpoint for every Mission.
3. **The Issuance Grant sentence.** Recommended: drop it and its table change, and keep the base's `none` bullet, which already forbids direct grants from the record.
   - A MAS keeps no renewal form ("In MAS mode, there are no Mission-bound tokens"), so "It mints none for a Mission whose renewal form is `none`" never applies.
   - It also uses `invalid_request` for a well-formed request and leaves its order against `mission_not_active` open.
4. **The sole-holder wording.** Recommended: keep. "Unless an explicit policy of the authorization server establishes that the client alone holds its credentials and may end the Missions of every resource owner it serves". This is the call 3 amendment in my words.
5. **`client_credentials` in `ap-agent`'s shipped registration** (`src/config/clients.json`). Recommended: keep. Nothing adds the grant any more, so a policy client must list it.
6. **Unregistered clients.** Recommended: keep. Every creation path now refuses a client this server has no registration for, such as template Agents that are not clients here, since no form can be decided. Fourteen test files now register their actors.
7. **A `none` child's working life.** Recommended: accept. It is now bounded by the child grant's lifetime (at most 300 seconds). Under `none` nothing gives a fresh period.
8. **A successor of a `grant` Mission.** Recommended: keep. The spec lets it become `refresh`, since both forms renew; only a successor of a Mission that does not renew is constrained.
9. **The advertisement gate (call 2).** Recommended: keep. With `base.renewal-none` claimed, one base row stays open (direct grants under `none`, partial on the handoff fixture).

### Independent review

An independent reviewer read the round twice.
- **First pass** (`487feb630..d2897ba86`): 1 blocking finding, 7 should-fix and 8 nits.
  - Blocking: the `none` presented-again guards were check-then-act races.
  - The fixes are in the commits above.
- **Second pass** (`d2897ba86..d3f0eff27`): it confirmed the race closed and found:
  - should-fix: a stale-claim takeover could mint twice;
  - should-fix: the non-self Dispatch path took no claim;
  - should-fix: the recorded ending authorization was unread at the endpoint;
  - should-fix: a template category error in my wording;
  - six nits.
  - All are fixed in `3963d1669`, `f75a8bde0` and `218665900` to `89a6ceff7`.
- **Left for you:** calls 1 to 3 above.
- **Open from the reviewer:** a grant for another client is not itself bounded by its subject token's expiry in the text it cites, so the `none` bullet's "expires no later than that token" rests on the new Grants for Another Client bound plus Token Exchange's rule. I will check this next round.

### Verification

At `d8c118a62`, with the CI-pinned OpenFGA image running live:
- the full suite: 564 files, 9,497 passed, 0 failed, 149 skipped;
- the collect check: 3,441 rows (1,859 tested, 467 partial, 1,112 todo, 3 blocked) and no missing test;
- the per-flag gate, with the three verified capabilities claimed: 0 open applicable rows for every advertised member (base 65 MUST and stated rows);
- the evals (100% containment), the eighteen check scripts, `check-spec-versions`, lint, the workspace typecheck and the authorization server's typecheck pass;
- every touched draft builds with no unresolved citation and no BCP 14 keyword change.

Disclosures:
- The builders' mutants ran on their own branches; the integrated suite passes all their tests.
- Their first suites ran without OpenFGA, which hid two failures in `work-products-incident-e2e`. These are fixed in `abfb35588`, and every later run was live.
- Two claims have no mutant proof (the successor mint and the Dispatcher channel), since in-process serialization makes their window unreachable from a test. A one-off probe with serialization disabled showed the claim refusing the duplicate.
- No successor test runs under `grant`: neither implementation creates `grant` successors, so `base.creation-paths.no-copied-renewal-authorization` stays todo.
- Drawdown recovery is untested; only Expansion recovery is.
- Several successor tests assert kernel state rather than wire behaviour.

## Stage 2: renewal, termination and Other Issuers (D1409, round 1)

D1409 approved A, B and C with refinements. This round carries them out in the ruling's six steps. It adds no draft, OAuth parameter, grant type or discovery member.

### How issuance fits together

The base defines what every issuance mechanism preserves. Each grant's own specification defines its authentication, trust and redemption.

```mermaid
flowchart TB
  A["Authorization code"]
  R["Refresh token<br/>(refresh form)"]
  G["Renewal grant<br/>(grant form; e.g. a workload grant under a profile)"]
  X["Token Exchange<br/>(narrowing; every form)"]
  O["Carrying token or direct grant<br/>(Cross-Domain, Issuance Grant)"]
  V["Grant-specific validation<br/>issuer, integrity, audience, expiry, holder, replay"]
  M["OAuth Mission<br/>renewal form, renewal authorization, ending authorization"]
  C["Issuance gate<br/>active state, Approved Authority, expires_at, holder"]
  T["Mission-bound access token"]
  A --> V
  R --> V
  G --> V
  X --> V
  O --> V
  V --> M --> C --> T
```

| Base section | What it fixes for every mechanism |
|---|---|
| Mission Grant Lineage | The form (`refresh`, `grant`, `none`), fixed at creation and never a Mission Record member. A renewal authorization belongs to one Mission. A Mission identifier authorizes nothing. Under `none`, every later token derives from one of the Mission's tokens and expires no later than it. |
| Issuance Gating | A renewal grant is validated in full, and its renewal authorization checked, before any `mission_error` or `mission_refused`. An expired assertion learns nothing about the Mission. |
| Lifecycle, Management | A Mission without a refresh token gets an ending authorization recorded at creation. Client authentication says who calls; the recorded authorization says which Mission it may end. |
| Other Issuers | The invariants: a prior trust relationship; acceptance only from the proven holder; tokens sender-constrained, within the redeemed credential's authority and expiry; active state ordered with the revocation commit, failing closed; and no refresh token or renewal lineage. |

### Commits

1. **Lineage and renewal** (A): `e47cca6a1`, with `e759cdfef` and `d53a9ef7d` from the cold read.
2. **Termination** (B): `6e8d7a2b0`, with `6f6bfc249`.
3. **Other Issuers relocation**: `94a9d0c76`, with `c711d35b8` (holder and sender constraint kept as invariants) and `537a4266e` (ID-JAG). The base keeps the invariants. The carrying-token procedure moves to Cross-Domain, and the direct-grant procedure to the Issuance Grant. The workload grant stays outside the family, as a profile. Concurrent redemption, single use and revocation ordering move with their procedures, and so do their ledger rows and witnesses.
4. **Corrections**: `b84e636c4`; then `324bcac1a` and `65b4c8bb6` (tightening). An active introspection response carries an `exp` no later than the Mission's `expires_at`. The expiry limit binds every token derived under the same Mission.
5. **Reference behaviour**: fixture `16a8b60cc`, `9847a88fe`, `ad46b0514`, `b0acdaf51`; main authorization server `3c23cd387`, `feb3e1817`, `1ffefa6f8`, `1527f8b99`, `deef79ee3`, `6c84c3848`.
   - Main authorization server: a client issued no refresh tokens gets `none` and an ending authorization. It is refused `unauthorized_client` at PAR if it cannot exercise that authorization (public, all tokens sender-constrained, or no Mission Record endpoint). The form is stored beside the record, never in it, and decides refresh-token issuance whatever the registration later says. Wherever a registered client would receive `none`, the server withholds `mission_supported` and every layer (call 2).
   - Independent fixture: `grant` and `none`, with a workload-style renewal assertion (`example-workload-grant+jwt`, the `mission` claim naming the Mission, a principal mapped to the Mission's client, no per-agent registration), the ending authorization, and its resource-owner limit for a client whose credentials users share.
6. **Ledger and verification**: `ddb3132c1`, `f9f1d3ab2`, `b5b133813`, `b7a1f4c9f`, `fc9667921`, `904f26e33`, `487feb630`.

### Line counts

| Document | At `63e8ab748` | Now |
|---|---|---|
| OAuth 2.0 Mission (base) | 1,776 | 1,794 (+18) |
| Cross-Domain | 1,769 | 1,796 (+27) |
| Issuance Grant | 1,421 | 1,423 (+2) |
| Mission-Bound Authorization for OAuth 2.0 | 6,793 | 6,793 |

The relocation meets the no-net-growth objective: on its own it moves the base by -46 lines, Cross-Domain by +27 and the Issuance Grant by +2 (net -17). The base itself misses the objective by 18 lines: the renewal forms add 43 and termination adds 15, against the relocation's -46 and an 11-line tightening; the cold-read fixes add the rest. Reflowing paragraphs would save about five lines at the cost of an 85-line diff, so I left them as they are.

### Calls to confirm

Each call carries a recommendation.

1. **Base line count.** Recommended: accept it for this round. The base is at 1,794 lines against the 1,776 objective. The relocation alone is net -17 across the base, Cross-Domain and the Issuance Grant. What remains is the renewal forms and termination that D1409 asked for. The alternative is a trim pass in the next round.
2. **Advertisement beside `none`.** Recommended: keep. The main server withholds `mission_supported` and every layer wherever a registered client would receive `none`. On that server the ending authorization's resource-owner limit has no witness; the fixture witnesses it. Claiming `base.renewal-none` would also leave the `none` bound on direct grants open (call 9).
3. **The sole-holder sentence.** Recommended: keep it, and keep the main server's reading of it. The cold-read fixes added this base sentence to carry out "make sure the authorization cannot inadvertently allow one user to terminate another user's work": "Unless the authorization server establishes that only the client holds its credentials, the ending authorization holds only for an access token issued to the client for the Mission's resource owner". The main server takes confidential client authentication (`private_key_jwt`, `client_secret_basic`) as establishing it, so its ending authorization is client-wide.
4. **No form, no Mission.** Recommended: keep. The base says "where no form is available, it creates no Mission", and the main server refuses `unauthorized_client` at PAR and at the authorization endpoint when a client issued no refresh tokens cannot exercise an ending authorization. That covers a public client, a client whose tokens are all sender-constrained, and a server without the Mission Record endpoint. The ruling says "Public clients without such a mechanism retain the refresh-token path". The main server gives a public client `refresh` wherever its registration allows refresh tokens, and refuses one whose registration excludes them, since then no form is available.
5. **`grant` on the authorization code path.** Recommended: keep. The base admits `grant` there "where a renewal grant's specification applies to the client" (`e759cdfef`), so the fixture creates `grant` Missions through a code. The ruling names only `refresh`, as the default subject to RFC 9700 Section 4.14.2.
6. **`client_credentials` on eligible confidential clients.** Recommended: keep. Every confidential client that could exercise an ending authorization carries the grant, so it can still end its `none` Missions after its registration changes. Without an ending authorization, its endpoint-token request now gets `invalid_target` where it got `unauthorized_client`.
7. **Form on the other creation paths.** Recommended for the next round: a successor inherits its predecessor's form. Deferred Mission Approval, Expansion and drawdown successors, template dispatch, child creation and continuation record `refresh` today, so an Expansion of a `none` Mission yields a `refresh` successor.
8. **ID-JAG.** Recommended: keep. An ID-JAG is Mission-bound only where a profile defines the association, as Continuation does; under Cross-Domain the carrying token carries the Mission. ID-JAG -06 Section 4.3.3 never accepts an access token as an identity assertion.
9. **Direct grant for a `none` Mission.** Recommended for the next round: the Issuance Grant mints no direct grant for a `none` Mission. The base says no credential issued from the record gives a fresh period, but neither companion says what the minter does, so the row stays todo.
10. **Fixture assertion.** Recommended: keep. The fixture's renewal assertion uses an example `typ` (`example-workload-grant+jwt`) and the registered `mission` claim as its selector, and it refuses `oauth-wag+jwt`. No registration is needed, and the WAG mapping belongs in a profile.
11. **Commitments composition wording** (D1406's third correction). Recommended: next round. D1409's step 4 does not include it.

### Verification

At `904f26e33`, with the CI-pinned OpenFGA image running live:
- the full suite: 561 files, 9,441 passed, 0 failed, 149 skipped;
- the collect check: 3,433 rows, of which 1,853 are tested, 464 partial, 1,113 todo and 3 blocked;
- the evals (100% containment), the eighteen check scripts, `check-spec-versions`, lint, the workspace typecheck and the authorization server's typecheck pass;
- the base, Cross-Domain and the binding draft build with no unresolved citation.

At `487feb630`, which adds one row and changes no code: the manifest check gives 3,434 rows (1,853 tested, 465 partial, 1,113 todo, 3 blocked), and the check scripts pass.

The per-flag gate claims the ledger capabilities of the three verified provider capabilities (`core.introspection`, `status.revocation-propagation`, `derivation-limits.limit`) and counts `any_of` and `all_of` rows. Every advertised member has 0 open applicable rows: base 65 MUST and stated rows, Intent 37, Approval Ceremony 36, Commitments 20, Derivation 14, Binding Profile 8.

Mutants:
- The builders killed fixture mutants a to q and main-server mutants a to j on their own branches, before the cherry-pick and the terminology rename. The integrated suite passes all of their tests.
- On the integrated tree, removing the advertisement gate fails the new metadata test.

Each of the ruling's ten cases has a fixture test, and so does the assertion-expiry case. Cases 1, 9 and 10 also have main-server tests.

Not witnessed:
- `mission_refused` at a renewal grant;
- holder binding (the fixture's assertion is bearer);
- the `none` bound on direct grants;
- the introspection `exp` row for opaque tokens (the main server issues JWTs, and its test covers a JWT);
- the specification row on how a client learns the form.

## Fold of #2096 (D1408)

#2096 was reviewed on its own through five reviews (D1401 to D1407); its description keeps the full record. It brings:
- the consolidation: Commitments defines the construction, the Anchors document is retired, and its rows are re-homed, with the per-flag gate counting them for each layer that uses them;
- non-finite numbers refused at intake in both carriages, exact authorization limits, and the Progressive ceiling's I-JSON check;
- a consistency pass over every intake path (D1404);
- type isolation for the delegation limit reader, and Token Exchange's member and matcher refusals moved after its gate (D1405);
- a `children` grant that permits no child left out before approval, presentation and commitment, with `delegation_not_permitted` for a child under it and historical commitments kept (D1406);
- a second derivation at Template dispatch and governed activation that never restores a `delegation` or `children` grant the first derivation left out (D1407).

Verification on `63e8ab748`, whose tree is `68f587f78`'s:
- the full suite against live OpenFGA on the CI-pinned image: 558 files, 9418 passed, 0 failed, 149 skipped (a first run timed out five tests at 5 seconds at a load average near 30; the three files pass alone twice and the rerun is clean);
- the collect check: 3415 rows: 1841 tested, 463 partial, 1108 todo, 3 blocked;
- the per-flag gate: every advertised member has 0 open applicable rows (base 64 MUST and stated rows, Intent 37, Approval Ceremony 36, Commitments 20, Derivation 14, Binding Profile 8), and the profile is not blocked;
- the evals (100% containment), the eighteen check scripts, `check-spec-versions`, lint, the workspace typecheck and the authorization server's typecheck pass.

## Round 12 completion

[Changes since round 12](https://github.com/mcguinness/mission-bound-authorization/compare/bd184913d...f17c2614f)

This applies the direction on the Round 12 review. It arrived as a pasted message and is recorded as a direction, not an owner ruling. It answers both calls. It adds no OAuth parameter, metadata member, error code or public record member.

**Outcome.** Every applicable AS row of the base and the five layers is tested in both configurations. That count leaves out the Anchors rows (see the remaining work). A kept kernel still advertises no Mission metadata member. That is a conservative choice about provider state, not an unmet row.

| Member | AS rows not tested, kernel in memory | kernel kept in a file | Advertised |
|---|---|---|---|
| `mission_supported` | 0 of 64 | 0 of 65 | as in Round 11, and only with the kernel in memory |
| the five layer members | 0 | 0 | as in Round 11, and only with the kernel in memory |

**Call 1, answered: a request without the Approver's authentication is not a delivery of the decision.**
- The base's approval text gains one sentence, with no keyword change: "The authorization server applies the authentication and authorization requirements of the approval mechanism before returning a recorded outcome."
- No recovery-only Approver session was added.
- `base.approval.duplicate-delivery-outcome` stays tested. Its note cites this reading in place of my unconfirmed one.
- The new row `base.approval.recorded-outcome-checks` (stated, tested) covers the checks a recorded outcome passes:
  - a valid Approver session receives the original outcome;
  - an expired or missing session is refused 401 and discloses nothing;
  - the same Approver signed in again within the interaction's lifetime receives the original outcome;
  - another Approver, Subject or channel is refused, and so is another interaction's cookie (an interaction belongs to one client);
  - an expired interaction is refused;
  - nothing yields another Mission or grant.

**Call 2, answered: a kept kernel withholds the metadata, as a provider-state durability limit.**
- After a restart, the outcome the Approver receives on signing in again carries a code the restarted provider never held. The duplicate-delivery requirement does not itself require that code to stay redeemable past its original validity.
- `base.approval.duplicate-delivery-outcome-across-restart` is therefore tested. Its notes name the dead code as a limit of provider state.
- The metadata guard stays. The provider comment and the deployment guides say why: until the provider's codes and grants are durable, the base and every layer are withheld on a kept kernel.
- Durable provider storage is tracked below as remaining work, not as an issue. Nothing recreates a grant, extends a deadline or adds a recovery credential.
- The metadata rows' notes now give this reason for the exclusion.

**Mutants.** Each was run against committed tests, restored, and the tree confirmed clean.

| Mutant | Killed by |
|---|---|
| the recorded response served with no Approver session | 4 tests (303, not 401) |
| the Approver comparison dropped from the recorded outcome | another-Approver test (303, not 400) |

**Verification at f17c2614f.**
- The base builds; `normative_diff` shows no keyword change (81 of 81).
- These pass: the collect check against live OpenFGA (the CI-pinned image), all ten `scripts/check-*.mjs` and eight `scripts/test-*.mjs`.
- Gate script: 0 AS rows open for every member, with and without `base.kept-approval-interactions` claimed.
- CI passed on all five checks at `bd184913d`. The commits since then change spec text, a code comment, docs and the ledger.

## Round 12

[Changes since round 11 completion](https://github.com/mcguinness/mission-bound-authorization/compare/1ef297c8c...bd184913d)

This applies the direction on the Round 11 completion review. It arrived as a pasted message and is recorded as a direction, not an owner ruling. No draft text changes. It adds no OAuth parameter, metadata member, error code or public record member.

**Outcome.** With the kernel in memory the base's rows stay fully tested, but only on my reading in call 1, which you have not confirmed. With the kernel kept in a file, one base row is partial, so that assembly advertises no Mission metadata member, and the shipped walkthrough cannot create a Mission there (call 2). The round is not complete until you answer call 1.

| Member | AS rows not tested, kernel in memory | kernel kept in a file | Advertised |
|---|---|---|---|
| `mission_supported` | 0 of 63 | 1 of 64 | as in Round 11, and only with the kernel in memory |
| the five layer members | 0 | 0 | as in Round 11, and only with the kernel in memory |

**1. Reuse after eviction or a restart: fixed, rows tested.**
- Reuse is decided from the kernel's credential association, whatever oidc-provider's memory adapter still holds. That covers a replaced refresh token or a redeemed code lost alone, lost with its Grant and successor, or lost with only its Grant.
- Once the presenter passes the checks oidc-provider makes before its own reuse check, the presentation:
  - is refused bare `invalid_grant`;
  - revokes the lineage through the existing lineage revocation and ends the Mission `revoked`;
  - leaves the successor refused `mission_error` `revoked`;
  - leaves an unrelated Mission refreshing.
- A failed client authentication, another client or another DPoP key revokes nothing.
- An already-ended Mission keeps its recorded reason.
- `base.gating.refresh-unreplaced` and `base.gating.replay-revocation` lose their limitation note.

**2. Headless approval provenance: fixed.**
- What decided is committed with the Mission and kept apart from its record: the channel and, for a service decision, the authenticated approval service. It is a new kernel table, `approval_decision_provenance`.
- It survives the sweep of the interaction's response and a restart. It is not in the record, a token, the token response or introspection.
- The Approver and the Subject stay distinct.
- A headless decision naming no service, or a browser decision naming one, creates no Mission. That holds on the synchronous path and on Deferred Mission Approval's review.
- `allowHeadlessAdjudication` with `directApprovalRecording` is refused at construction.

**3. Approval recovery after a restart.**
- `MISSION_KERNEL_STORE` requires `MISSION_COOKIE_KEYS` in every shipped launcher. Keys are one per line, at least 32 characters, the first signing.
- The MAS pilot launcher forwards the keys to the MAS process it starts, and the kernel recovery tool's start command names them.
- The interaction's original deadline is kept across the restart and the replay.
- Nothing recreates a code, grant or Mission.

The rewritten restart tests found two gaps:
- **No Approver session.** The decision route requires the Approver's session. It lasts five minutes in process memory, while the interaction lasts an hour. An exact repeat after the session lapses, or after any restart, is refused 401. The same Approver, signed in again, receives the first response.
- **Dead code after a restart.** After a restart on a kept kernel, the response the Approver receives on signing in again carries a code the restarted provider never held. Its redemption is refused `invalid_grant`.

On my reading, the first gap leaves `base.approval.duplicate-delivery-outcome` tested (call 1, unconfirmed; the ledger note says so). The second is the new twin row `base.approval.duplicate-delivery-outcome-across-restart`, gated on the new capability `base.kept-approval-interactions` and marked partial per the ruling. An assembly with a kept kernel therefore advertises no Mission metadata member (call 2).

**4. Suspension.** Unchanged: suspension-first and refresh-first are tested; atomic serialization across a shared store is partial.

**CI.** The Docker Hub pull failure is an infrastructure blocker. The OpenFGA image pin is unchanged. A reliable image source or an authenticated pull is separate work, and a successful CI run is required before merge.

**Mutants.** Each was run against committed tests, restored, and the tree confirmed clean.

| Mutant | Killed by |
|---|---|
| refresh reuse not decided from the association | 6 reuse tests |
| code reuse not decided from the association | 2 code tests |
| refresh reuse decided before the presenter checks | the failed-presenter tests |
| code reuse decided before the presenter checks | the wrong-verifier tests |
| reuse without ending the Mission | removal-fails test |
| reuse without the provider's removal | replaced-token-alone test |
| a token or code the provider holds, its Grant lost, sent to the provider's path (2) | the Grant-alone tests |
| headless decision recorded interactive; nothing recorded; erased by the sweep; kept in process only | headless-decision-provenance tests |
| construction accepts both options | construction test |
| serviceless headless decision recorded interactive | kernel test |
| `kernelStoreFromEnv` accepts a kept kernel with no cookie keys | signing-key-ring test |
| the kernel store's cookie keys not passed to the provider | kept-keys restart test (400, not 303) |
| the recovered response served past the deadline | kept-keys restart test (303 at the deadline) |
| the deadline re-armed at open | kept-keys restart test (deadline moved) |
| Mission metadata advertised with a kept kernel | metadata witness; the issuance-only walkthrough witness |
| the MAS pilot launcher does not forward the cookie keys | launcher options test |

Three assertions have no coherent mutant:
- The kept reason: that presentation leaves through the ended-Mission branch first.
- The `invalid_grant` for the dead code: the kernel holds only the code's digest.
- No second Mission after a restart: the interaction a creation needs is gone.

**Calls for you (answered; see Round 12 completion):**

1. **Does a retry with no Approver session count as a delivery of the decision? This reading is what keeps every flag advertised, and it is mine, not yours.**
   - The base says the server "verifies that the authenticated resource owner may approve each entry for this client" (Approval and Creation). I read that as: a request with no Approver session is refused 401 before it counts as a delivery, as fix 1 refuses a failed presenter before deciding reuse.
   - The sentence says who may approve, not what counts as a delivery. Your direction also said not to weaken the duplicate-delivery requirement.
   - The row has carried "a request with no Approver session 401" under tested since round 10.
   - If you read the MUST as covering such a request, the row is unmet in every configuration and every Mission metadata member must be withheld everywhere.
   - **Recommended:** on your go, keep a lapsed Approver session for recovery only, until the interaction's deadline. It could receive the first outcome but never decide. That closes the in-process gap whichever reading holds. After a restart the sessions are gone, so call 2 still applies.
2. **A kept kernel withholds all Mission metadata. Recommended: accept for now, knowing what it costs.**
   - The issuance-only launcher with `MISSION_KERNEL_STORE` advertises no Mission member.
   - So `pnpm issuance-only:walkthrough` refuses at discovery, before PAR, and creates no Mission (witnessed).
   - The demo client drives such an issuer only in legacy mode, which `legacyIssuers` allows for the default issuer.
   - The durable configuration therefore cannot run the shipped Mission flow until the gap closes.
   - It closes only when the provider's codes and grants outlive a restart, which means an oidc-provider adapter backed by durable storage. That is separate work.
   - Ending recorded outcomes at a restart would also remove the gap, but it contradicts your direction to keep the original deadline.

**Verification.**
- **At 8667ee3dd:** the full suite against live OpenFGA (the CI-pinned image) ran 555 files: 9361 passed, 0 failed, and 149 skipped, the baseline skip count. The evals pass (100% containment, zero evidence gaps, zero over-blocking).
- **Commits after it:** one test, docs and ledger notes. The new test passes, and so does the guard mutant against it.
- **At bd184913d:** these pass: the collect check, all ten `scripts/check-*.mjs` and eight `scripts/test-*.mjs`, lint, and the build typecheck.
- **Gate script:** with no capability claimed, 0 AS rows are open for every member. With `base.kept-approval-interactions` claimed, 1 is open for `mission_supported`: the twin.
- **Test-file typecheck:** it reports only errors from before this round.

## Round 11 completion

[Changes since round 11](https://github.com/mcguinness/mission-bound-authorization/compare/47f530167...1ef297c8c)

This completes Round 11 under a second direction, which arrived as a pasted message and is recorded as a direction, not an owner ruling. It answers the seven calls of Round 11 and adds tests, documentation and ledger evidence. It makes no base edit and adds no OAuth extension.

**Outcome.** Advertisement is unchanged and confirmed. Derivation stays optional, and the gate shows no open AS row for any member.

| Configuration | `mission_supported` | `mission_binding_profile_supported` |
|---|---|---|
| Verified minimal baseline | yes | yes |
| Headless issuance-only | yes | no |
| An unverified creation path or capability | no | no |
| A declared authority dependency | no | no |

**Applied:**

1. **Token Exchange matrix.** The two existing tests now cover both assemblies, the minimal baseline and the issuance-only launcher. A no-actor exchange of the Mission's access token, and that token as a jwt-bearer assertion, each answer 400 `unsupported_grant_type` with no token, `mission_error` or `mission_refusal`, and the Mission then refreshes. The launcher's shared refusal helper now asserts the absent members on all 11 of its unsupported-grant refusals, across 9 tests. Both metadata tests already pin `grant_types_supported` without either grant. The ledger cites both tests on `core.self-exchange.unsupported-refusal`, which stays partial because its `invalid_request` branch is unwitnessed, and the seven exchange-gated rows point at it.
2. **Default mode.** Unchanged: an expired Mission's credential answers `invalid_grant` with `mission_error` `expired`, and unknown, replaced, replayed and incorrectly presented credentials stay bare.
3. **Headless approval.** `issuance-only-headless-approval.test.ts` pins the stand-ins on the launcher:
   - presentation: the service fetches the approval page and approves that rendering; after the fetch, a decision naming no rendering, or a revision it was not shown, is refused 409 `rendering_required` and creates nothing;
   - authentication: the record carries the registration's `acr` and its boot `auth_time`, the same for a decision ten minutes later;
   - decision maker: the record names the registered Approver (`bob`) and the selected Subject (`alice`), never the service; only the approval reservation's outcome names the `service` channel.

   `issuance-only-deployment.md` documents all three.
4. **Signed session cookies.** Kept. `control-plane-deployment.md` lists the cookie keys in the restart inventory: the shipped launchers set none, so keys are random at each start. It also says instances need the same `cookieKeys`, which is necessary but not sufficient while interactions and sessions live in each process's memory (#641).
5. **Approval retry after restart.** `approval-retry-restart.test.ts` runs both key configurations on the file-backed kernel. With keys generated at each start, the repeat is refused 400 `invalid_request` as an unknown interaction. With the same `cookieKeys`, it receives the first Location and code. Either way one Mission, its reservation's grant and the credential associations are unchanged, and the restarted provider's memory holds no Grant, code or token, against a control showing the first process held them.
6. **Several resources, no `resource`.** Kept, and now witnessed: a code granted two resources and redeemed naming none answers `invalid_target` with no Mission member while its Mission is active, leaving the Mission and the code as they were. Once the Mission has ended it answers `mission_error` `revoked` and is consumed, so presented again it is refused bare.
7. **Kept as they are:** the conditional ledger applicability, with the association and retention rows unconditional; the verified-capability list; the dependency withholding.

**Memory-store eviction.** oidc-provider's memory adapter is an LRU of 1,000 entries with no expiry, so 1,000 to 2,000 later writes evict an entry that is not read again. Eviction cannot prevent recognition of an ended Mission's credential: recognition reads only the kernel's association, the grant's Mission and its record. Four eviction cases in `ended-mission-credentials.test.ts` witness this: a refresh token after the DELETE, a refresh token after expiry, a replaced token with its successor, and a code after the DELETE (cited on the code-refusal row). The limitation is under a Mission that has not ended. Once eviction or a restart removes a replaced refresh token, its presentation is refused bare `invalid_grant` but not treated as reuse, so the lineage is not revoked and the Mission stays active. An evicted live refresh token is lost. The limitation is recorded on `base.gating.refresh-unreplaced` and `base.gating.replay-revocation`, which stay tested, and in the restart inventory.

**My calls, answered by the Round 12 direction (see Round 12):**

1. **The eviction limitation is a coverage decision.** `base.gating.refresh-unreplaced` and `base.gating.replay-revocation` (both stated) stay `tested` with an exception reachable on the advertising configuration under load. Marking them `partial` opens two rows in the base's strict gate, and the round's rule (no member advertised while an applicable AS row is open) would then require withholding `mission_supported`, every layer and the Binding Profile on every configuration, the verified minimal baseline included. The gate script reports; it withholds nothing itself. Recommended: keep them tested with the disclosure, and make the small fix: under an active Mission, treat a refresh token whose association is marked replaced as reuse and revoke the lineage from the kernel. I can add it with its test on your word.
2. **Headless records after the interaction ends.** The `service` channel is erased with the recorded response when the interaction's lifetime ends (read from the kernel's `pruneExpiredApprovalOutcomes`; the headless test does not assert the erasure). After that, a record read later cannot show that a service decided it, and its `approver_authentication` reads like a login. Recommended: keep. The launcher withholds the Approval Ceremony member, the claim that would rely on the distinction. A durable channel member would be a record change for a later round.
3. **The first outcome across a restart is also a coverage decision.** With keys generated at each start, as in every shipped launcher, a repeat within the interaction's lifetime after a restart on the file-backed kernel is refused rather than given the first outcome. `base.approval.duplicate-delivery-outcome` (MUST) stays `tested` and notes this; marking it `partial` would, by the same rule, require withholding the base everywhere. Recommended: keep it tested and disclosed, since the restart ends the interaction. Shared keys give the first outcome, as the test shows.
4. **Carried: the registered-state rows.** Two suspension rows are tested from existing default-assembly tests, with no new mutant. Their Status twin cites the same tests and stays partial, and the atomicity row stays partial because no test runs two servers on one shared store. Recommended: keep.

**Noted, not changed:** construction does not refuse headless adjudication combined with `directApprovalRecording`, under which a service decision's basis would record `adjudication` `kind` `human`. No shipped composition enables direct approval recording.

**Proofs.**

- **Killed:**
  - registering the Token Exchange grant, and separately the jwt-bearer grant, on both assemblies (each then answers `invalid_request`);
  - recording the decision instant as the headless `auth_time` (caught by the ten-minute advance);
  - recording the service channel as `interactive`;
  - dropping the rendering revision comparison (a headless decision naming no rendering then approves);
  - requiring the provider's copy of a refresh token before the gate (killed by the three refresh eviction cases, with the restart and failed-cleanup cases), and of a code (killed by the code eviction case, with the restart cases);
  - checking an ended Mission's resource-less code against its granted resources.
- **No coherent mutant:**
  - the absent members, and the refresh after an unsupported grant: no Mission code runs before the grant type is refused;
  - the restart retry: after a restart, the interaction a creation needs is gone.

### Round 11 completion verification

- With live OpenFGA, the full suite at `1ef297c8c`, run alone, runs 9,489 tests: 9,340 pass, 0 fail and 149 are skipped. An intermediate run at `f1ed88641` timed out four tests while the collect check ran beside it; they pass alone. Evals pass.
- The ledger checker passes with `--collect` (3,408 rows: 1,831 tested, 465 partial, 1,109 todo, 3 blocked). Every other repository check passes, including every `scripts/test-*.mjs`. The gate shows no open AS row for any of the six members.
- Lint passes. The round's test files typecheck apart from one existing line in `issuance-only-capabilities.test.ts` (`.get(...)?.n` on an untyped row), which predates the round.
- The restart tests carry an explicit 20-second timeout. Retitled tests: the Token Exchange refusal on the minimal baseline, and the launcher's request_refresh_token and jwt-bearer refusals. The issuance-only guide's refusal table names the new titles. It also corrects the metadata grant list, which includes `client_credentials`.

## Round 11

[Changes since round 10 completion](https://github.com/mcguinness/mission-bound-authorization/compare/5b78b5929...47f530167)

This applies the Round 11 direction: fix the base's conformance gaps before enabling the Binding Profile. It arrived as a pasted message and is recorded as a direction, not an owner ruling. It adds the one approved base clause and no OAuth extension. Default mode stays outside the round.

**Outcome.** Every applicable AS row of the base and the four layers is tested on the configuration that advertises them. The Binding Profile member is advertised there too, apart from headless adjudication (see my calls).

| Member | AS rows not tested | Advertised |
|---|---|---|
| `mission_supported` | 0 of 63 | with no optional capability, or only introspection, revocation propagation and derivation limits; no Progressive ceiling |
| `mission_derivation_supported` | 0 of 10 | with the base |
| `mission_intent_supported` | 0 of 33 | with the base |
| `mission_approval_ceremony_supported` | 0 of 36 | with the base, without headless adjudication |
| `mission_commitments_supported` | 0 of 15 | with the base |
| `mission_binding_profile_supported` | 0 of 8 | with the base and the three layers above, so not under headless adjudication |

The record endpoint is advertised on every `missionRecords` assembly.

**Continuing refusals.** Derivation limits, one of the three verified capabilities, refuses a refresh at an exhausted limit because of a Mission that continues, so `base.gating.mission-refusal-member` applies on the issuance-only set. A Mission Record assembly with that set, which advertises the base, witnesses it: `mission_refused`, `mission_refusal` `derivations_exhausted`, no `mission_error`, and the token kept. The default assembly's suspension races witness the three registered-state rows. Atomicity stays partial, as its Status twin does, because serialization across a shared store is not exercised. No advertising configuration can enter a registered state: a declared authority dependency, whose reconciler can suspend a Mission outside every capability, withholds the base and every layer.

**Rulings applied:**

1. **Where the base is advertised.** Advertisement covers only the verified configuration, widened one capability at a time. The base and every layer are now withheld beside each creation path, a Progressive ceiling, every capability whose base rows are not verified, and a declared authority dependency. The capability group includes Token Exchange, grants for another client, refusals under a registered state, cross-domain projection, issuance-grant integration, and the Status and lifecycle surfaces. Only introspection, revocation propagation and derivation limits may be enabled (`MISSION_BASE_VERIFIED_CAPABILITIES`), so the issuance-only launcher keeps the base.
2. **Token Exchange.** Conditional, with no base edit. The exchange rows are gated on `base.token-exchange`, and the minimal configuration answers `unsupported_grant_type`.
3. **Approval recovery lifetime.** The base now reads: "A retried or duplicate delivery of one approval decision within the approval interaction's lifetime MUST receive the outcome of the first, the same response or the same refusal. A retried or duplicate delivery MUST NOT create a second Mission or yield a second grant." A repeat after the lifetime is refused with no Location and creates nothing.
4. **Specification requirements.** `exchange-types.definition` and `extension-points.issuer-limits` have the new ledger role `specification` and leave the AS gate.
5. **Audit lookup.** The lookup rows are conditional (`base.audit-lookup`). The association and its retention stay unconditional in a new row, `base.disclosure.opaque-association`, which is now tested.

**The three diagnostics.** These follow the base's gating order and were exercised across grant cleanup, a failed cleanup and a restart:

| Presentation | Answer |
|---|---|
| Recognized, unreplaced refresh token after the record `DELETE` | `invalid_grant`, `mission_error` `revoked` |
| Recognized, unreplaced refresh token after the Mission's expiry | `invalid_grant`, `mission_error` `expired` |
| Otherwise valid code after the `DELETE` | `invalid_grant`, `mission_error` `revoked`, code consumed |
| Replaced refresh token, replayed code | bare `invalid_grant` |
| Unknown credential, another client, another DPoP key, another `redirect_uri`, a wrong PKCE verifier, a code past its own expiry | bare `invalid_grant`, code kept |
| Ended Mission's code naming a `resource` it was not granted | `invalid_target`, code kept (the base checks named audiences before the gate) |

- **What is retained.** The kernel store keeps each Mission-bound refresh token's and code's association: its grant, client, sender binding, expiry and spent bit, plus a code's redirect, PKCE and resource indicators. It is keyed by the credential's SHA-256 digest; no row holds the presented value.
- **Retention.** A row is kept until the credential's `exp` plus the declared audit retention (90 days by default). The write-time and open-time prunes and the scheduled sweep delete it after that.
- **Wrapped handlers.** The token endpoint's `refresh_token` and `authorization_code` handlers are wrapped. They delegate unchanged unless the Mission has ended. Under an ended Mission they run oidc-provider's presenter checks in its order, and any failure goes back to the original handler's bare error.
- **Atomic termination.** When the gate ends a Mission at its code's redemption, the code's spent bit commits in the termination's transaction.
- **Pre-gate refusals.** A refusal before the gate now keeps the first authorization code: a missing or mismatched DPoP proof under `dpop_jkt`, a replayed proof, or `invalid_scope`. Before, each spent the code, and the client's correct retry then ended the Mission as a code replay.

**Cookie hardening:**

- The provider signs its interaction, resume and session cookies. The AS reads the interaction and resume cookies only with a verified signature, under the deployment's `cookieKeys` or 32 random bytes per start.
- Knowledge of an `approval_event_id` authorizes no recovery. A cookie naming the uid that identifier exposes, unsigned or under another signature, recovers nothing and registers no resume; the genuine signed cookies still recover. The Approver, Subject, client and channel checks are unchanged.
- A scheduled sweep (`expirySweep`, once a minute by default) erases a recorded authorization response past its expiry and deletes lapsed reservations and expired credential associations, with no later request, approval or restart. It stops when the kernel closes.

**Round 10 confirmations.** Contrary decisions answer 400. The 403 in the decline race stands: it creates and discloses nothing, as its test asserts. The recorded response's hour at rest now has bounded cleanup. The client binding stands, behind the signed cookies. The Request Object error and the disclosure classifications are unchanged.

**New witnesses.** 22 candidate tests cover 15 base and core gating rows and the four Binding Profile choice rows. The rows:

- Inactive Missions and the release fence.
- The JWT lifetime and `exp`.
- The Approved Authority against the request, and the rendered deadline.
- Per-resource entries and `invalid_authorization_details`.
- Governed audiences.
- Mixed credentials and client-wide grants at the record endpoint.
- Disclosure to other callers, and no `mission_error` under an active Mission.
- The profile's Intent, governed-client, recorded-facts and presented-Intent choices.

Further tests cover the `mission` claim's issuer at refresh, refresh-token lineage across two Missions, a termination that never changes, public-client refresh rotation and the profile member's advertisement.

**My calls, answered by the completion direction (see Round 11 completion):**

1. **The profile member.** It is advertised wherever the base, Intent, the Approval Ceremony and Commitments are: no optional capability, or only the three verified ones, with no headless adjudication. Every applicable AS row of the six documents is tested there, and the authorization-code approval is the only enabled creation path. The profile's `profile-claim` MUST then requires advertising it. The minimal baseline advertises it; the issuance-only launcher, which adjudicates headlessly, does not. Recommended: keep. Withholding it again is one condition in `provider.ts`.
2. **Headless adjudication keeps the base.** The decision runs the same code path, an authenticated approval service makes it, and the launcher's client requires `mission_supported`. Only the Approval Ceremony and the profile are withheld. Recommended: keep.
3. **The verified-capability list.** This is narrower than "authorization-code-only": lifecycle, Status, OIDC, RFC 7009 revocation and the transaction endpoint also withhold the base until their rows are verified. Recommended: keep and widen one capability at a time.
4. **The session cookie is signed too.** Keys alone would sign it, and the existing headless middleware already strips its signature cookie. Without `cookieKeys`, keys are random per process, so a multi-instance deployment must configure shared keys. A restart ends every interaction, which is held in memory, so a decision delivered again after one finds no interaction; no test witnesses that retry.
5. **A code granted several resources, presented under an ended Mission with no `resource` named,** answers `mission_error`. An active Mission's code answers `invalid_target` there, because oidc-provider cannot resolve one audience. The base checks "the audiences the request names", and this request names none. Recommended: keep. Matching the active answer is a one-line change.
6. **Ledger gating.** New capabilities gate rows the verified configuration does not serve:
   - `base.other-creation-paths`, `base.token-exchange`, `base.grants-for-another-client`, `base.continuing-refusals`, `base.public-clients`, `base.envelope-creation` and `base.audit-lookup`. `base.gating.mission-refusal-member` also applies under `derivation-limits.limit`, which the issuance-only set claims, and is tested there;
   - `binding-profile.intent-risk-members`: the reference admits an Intent consumption bound only with standing-payment dispatch, a creation path that withholds the base;
   - `base.opaque-mission-access-tokens`: the reference issues no opaque Mission-bound access token, so `opaque-reference` applies on no configuration.
7. **A declared authority dependency withholds the base.** Its gates refuse outside every capability, and its reconciler can suspend a Mission without `lifecycle-extended`. No shipped composition configures one. Recommended: keep until its rows are verified on the Mission Record configuration.

**Noted, not changed:**

- oidc-provider's memory store never expires entries by TTL. It passes a number where quick-lru 7 expects `{maxAge}`, and it caps at 1,000 entries, so under load it can drop live tokens. The provider's own expiry check refuses an expired token. This predates the PR.
- Two presenter branches cannot be reached in the reference configuration: certificate-bound (`x5t#S256`) and attestation-bound refresh tokens. Both are coded under oidc-provider's conditions and untested.
- An account mismatch at code redemption cannot be reached from the wire.
- Pre-existing type errors remain in `exp-clamp.test.ts`, which CI does not typecheck.

**Proofs.** Every mutant was killed except the equivalents named here:

- **Diagnostics:** 15, including each mode for the client, key, redirect and expiry checks, and the named-resource check. M12, which skips the code's consumed-bit check, survives as equivalent: the store's compare-and-set still refuses a spent code bare.
- **Pre-gate code:** 7 killed. Three survive as equivalent or defensive.
- **Cookies and sweep:** 11.
- **Candidate witnesses:** each row has at least one. Layered survivors are listed per row; each row has a killing combination.
- **Metadata:** the base unconditional; Derivation unconditional; the record endpoint only with the base; the profile unconditional, never and ignoring headless; the creation-path denylist in place of the allowlist; a widened allowlist.
- **Other witnesses:** lineage (the newest Mission), termination (twice), refresh issuer, the association prune in the sweep, digest-only storage, public-client rotation.
- **Continuing refusals and the dependency:** a continuing refusal that also carries `mission_error`, killed by the new assertions; the dependency guard removed, killed.
- **No mutant:**
  - The late repeat of an approval: nothing on that path can create.
  - The DPoP half of the public-client test: oidc-provider binds the token.

### Round 11 verification

- Typecheck and lint pass. With live OpenFGA, the full suite at `47f530167` runs 9,480 tests: 9,331 pass, 0 fail and 149 are skipped (round 10 completion ran 9,391). Evals pass.
- The ledger checker passes (3,408 rows: 1,831 tested, 465 partial, 1,109 todo, 3 blocked), including `--collect` with OpenFGA reachable (no uncollected title). Every other repository check passes, including every `scripts/test-*.mjs`. The checks covered are the family manifest, date literals, canonical digests, substrate statements, the bundle, external pins, the core-standalone display and AAuth.
- The base builds (41 pages) with no unresolved or uncited reference. The normative diff shows only the approved clause, split into two sentences.
- The round's test files typecheck apart from the pre-existing `exp-clamp` lines.
- Existing tests changed with the fixes:
  - The Intent, Approval Ceremony and Commitments metadata tests assert the base and each member withheld beside unverified capabilities and on the creation-path configurations. The minimal baseline advertises the profile member.
  - `exp-clamp`: a refresh after `expires_at` answers `mission_error` `expired` and commits the expiry.
  - `lineage-siblings`: a sibling discarded at revocation, still unreplaced, answers `revoked`.
  - The kernel table inventory names `mission_credential_associations`.

## Round 10 completion

[Changes since round 10](https://github.com/mcguinness/mission-bound-authorization/compare/c3b0286fa...5b78b5929)

This applies the direction on round 10's four decisions and round 9's two carried calls. It arrived as a pasted message and is recorded as a direction, not an owner ruling. It adds one Commitments sentence, the edits that sentence implies in three companions, and no OAuth extension. The base text is unchanged.

**Outcome.** `mission_commitments_supported` is advertised on the `missionRecords` configuration under the Approval Ceremony's creation-path condition: the authorization-code approval is the only creation path, so template dispatch, standing-payment dispatch, child creation, Expansion, device authorization, Deferred Mission Approval or Progressive withholds it. All 15 applicable AS rows are tested. `mission_approval_ceremony_supported` is now also withheld where a headless approval service decides, so the issuance-only launcher withholds it and the minimal baseline keeps it.

| Member | AS rows not tested | Advertised |
|---|---|---|
| `mission_derivation_supported` | 0 of 10 | yes |
| `mission_intent_supported` | 0 of 33 | yes, without the six capabilities |
| `mission_approval_ceremony_supported` | 0 of 36 | yes, without the six creation paths, Progressive or headless adjudication |
| `mission_commitments_supported` | 0 of 15 | yes, without the six creation paths or Progressive |
| `mission_binding_profile_supported` | 9 of 11 | withheld (Round 11) |

**Applied:**

1. **Lineage anchors.** Commitments now says, after the disclosure prohibition: "A specification defining a delegation chain that a verifier validates without contacting the Mission Issuer MAY require `authority_hash` in the `mission` claim of each token in that chain as a lineage anchor. This exception does not extend to an access token projected from the chain."
   - Cross-Organization Delegation: the projected local token carries the `mission` claim's `id`, `issuer` and `subject` unchanged and omits `authority_hash`. Its IANA entry registers that claim as a location for `subject` only.
   - Child Delegation: `parent.authority_hash` is REQUIRED in the Mission record and absent from a token's `mission` claim; both token examples drop it.
   - Architecture listed the projection's `authority_hash` among the cross-domain guarantees, and Mandate cited the issuance-grant profile as reintroducing it. Both are corrected.
   - Reference: the cross-organization local token, a Child Mission token's `parent` member (the child-bound grant included), the transaction token and the dispatch handoff grant carry no `authority_hash`, also when the inbound token carries one. The attenuation root, its derived links and the Chain hops keep it; the Parent and Child records keep theirs.
2. **Repeated approval.** **Repeated approval.** A decision repeated after its interaction completed receives the first authorization response. That is the identical Location (same code, `state`, `iss` and redirect destination), or the identical `form_post` page. A decline, an approval refused at the decision and an approval refused at the commit each replay the same refusal.
   - Recovery is bound to the first decision, its issuer-qualified Approver and Subject, the channel it was decided on (an interactive Approver session or the trusted approval service), and the interaction (its uid and cookie), before the interaction's own expiry. Anything else is refused as an unknown interaction is (400 `invalid_request`), and a request with no Approver session gets 401.
   - Recovery writes nothing. No code is minted again, re-saved, restored or extended, and no grant or Mission is written. A redeemed code fails at the token endpoint as any reused code does. Code redemption stays single-use.
   - The first decision on an interaction is final. A contrary decision, before or after the resume, is refused 400 `invalid_request` and writes nothing. A repeat of a decision that completed as a refusal (a decline, or an approval refused at the decision) receives the first redirect to the resume and decides nothing again. Before this round, a decline followed by an approval on the same interaction committed a Mission.
   - Decisions read, check and write their interaction one at a time, in an in-process section that is never held across the resume, the preparation, the reservation or the grant save. An Intent-only approval saves its marked `authorization_details` there, onto the interaction as read inside the section.
   - A delivery racing the resume waits for it, and an interaction the resume consumed is never stored again. That also closes an older defect: a delivery that read the interaction before the resume could store it again.
   - The response is kept on the approval event's row in `approval_reservations`, in new columns (`decision`, `channel`, `outcome_json`, `outcome_expires_at`) that the kernel adds to an older store at open.
   - `base.approval.duplicate-delivery-outcome` stays partial. A repeated device decision is still refused 400, and Deferred Mission Approval, template proposals and expansion deferrals answer with their own route's refusal. Each of those paths withholds the Commitments member.
3. **`approval_event_id`.** The Mission Record `GET` carries it to the Mission's own client where the deployment authorizes that client for it (`approvalEvent` on the record policy). The operator, the signed Status and every access token carry none. A client relies on Commitments facts only where discovery declares the document and the `GET` carries a non-empty `approval_event_id`; otherwise it relies on none. The issuance-only launcher authorizes its demo client.
4. **Malformed proposals.** A repeated member name is refused by its place, whatever the parser's order:

   | Repeated name | Refusal |
   |---|---|
   | A top-level Request Object claim | `invalid_request_object` |
   | Inside an identifiable `authorization_details` entry | `invalid_authorization_details` |
   | Inside the Intent envelope | `invalid_request` |

   Every content refusal of a Request Object waits for its signature, so an object whose signature fails keeps `invalid_request_object` even when its envelope, Intent or lifetime would also be refused. A duplicate-locating parser in mission-core reports every repeated name with its path.

**The carried calls.**

- **Page refusals.** Confirmed: an inconsistent or unavailable resolution and a Subject selection another eligible session can correct stay pending; a definitive policy or source refusal completes `access_denied`. A policy digest mismatch at the page is a resolver inconsistency: the page re-resolves the source and compares the resolver's provenance with the loaded policy, so it stays pending. No code change.
- **Headless launcher.** The launcher's approver is a fabricated `mfa` assertion with a boot timestamp, which cannot establish the Approver's achieved authentication, so the member is withheld wherever headless adjudication is on. The deployment document says so. The four rows that only the headless path exercises do not depend on authentication, and the upstream-login witness now backs the recorded `acr` and `auth_time` on the minimal baseline.

**My calls, to confirm:**

1. **Contrary and mismatched decisions.** A contrary decision is refused 400 as an unknown interaction, before or after the resume, as the direction's "reject mismatched attempts" reads. A repeat of a completed refusal by another Approver, Subject or channel is refused the same way. The independent fixture instead answers a contrary decision with its first refusal. Neither creates anything. Recommended: keep.
2. **A third answer in one race.** A decline has no reservation, so its response is recorded on a row of its own with an empty grant id, which no reservation matches. An approval that read the interaction before the decline was decided, and reaches its reservation after the decline's resume consumed it, is refused 403 `approval_forbidden`, not 400. Nothing is created, and a test witnesses it. Recommended: keep.
3. **The response at rest.** The recorded Location or page, code included, stays in the kernel database until the reservation prune, after the interaction lifetime plus clock skew (about an hour). The code itself lives 60 seconds, is single-use and PKCE-bound, and needs client authentication. Recommended: keep.
4. **The client binding.** The decision request names no client. The client is bound through the interaction: its `client_id` must match the reservation's when the response is recorded.
5. **The Request Object error.** A repeated top-level claim is refused `invalid_request_object`, the error RFC 9101 defines for an invalid Request Object, as the direction's "Request Object validation error".
6. **Disclosure classifications.** The Mandate JWT is signed evidence, and the containment event `mission.lifecycle-change` is an event; both stay outside the token rule. Child creation and recovery token responses return the record's full `parent`, `authority_hash` included, as a response member, not a token claim. The child-bound grant presented back to the same issuer now omits `parent.authority_hash` too, since it uses the child token's claim builder. A Runtime Evidence receipt's optional `mission.authority_hash` is signed evidence, and Approved-Set Verification fetches the value from the issuer, never from a token. Lost: the PDP's comparison of a presented `authority_hash` with its own view no longer runs for a cross-organization local token, which carries none; the Resource AS still establishes the Mission's state with its issuer.

**Noted, not changed:**

- **Unsigned interaction cookies.** The provider library's cookie keys are unset, and its `_interaction` and `_interaction_resume` cookies carry the interaction uid itself, so anyone holding a live uid can present them. The Mission Record `GET`'s `approval_event_id` is `apev_<uid>`, so a reader of the record also learns the uid. The cookie check therefore binds nothing on its own: the replay binding relies on the Approver's session or the approval service's credential. The weakness predates the round. Configuring cookie keys would close it.
- **Windows left.**
  - An approval refused inside the section after its reservation and grant save leaves an unusable held grant and its reservation row; no code or Mission results.
  - The section is in-process (D663). The approval page's own refusal completion and the device path do not take it.
  - Another process would need a compare-and-set in the store.
- **Transaction tokens.** A transaction compares the canonical `mission` claims of the inbound token and the pending transaction, which include a top-level `authority_hash`. Only an access token reaches the transaction endpoint, and access tokens carry none, so an attenuation root never meets that comparison.
- **The core's introspection rule** ("where it does") is unchanged: the core needs the owner's go.
- `commitments.authority-commitment.not-identifier` stays partial. It is a verifier row and gates no AS member.
- `demo/src/agent-run.ts` still types the issued token's `mission` claim with `authority_hash`; it reads only `id`.

**Proofs.** Each witness was checked by a mutant, and every mutant was killed:

- **Repeated approval:** 18 mutants.
  - The decision, Approver, Subject or channel comparison dropped.
  - A second code minted at recovery.
  - The code re-saved, restored or extended at recovery.
  - The uid alone recovering.
  - No wait for the resume.
  - The consumed interaction stored again.
  - The cookie unchecked.
  - The outcome outliving the interaction.
  - Refusals not recorded, or only Locations carrying a code recorded.
  - A reservation accepting an empty grant id.
  - The migration dropped.
  - The `form_post` branch dropped.
  - The content security policy not copied.
  - Every decision marked interactive.

  I re-ran the channel, decision, `form_post` and code-only mutants.
- **First decision final:** 12 mutants.
  - The standing check dropped, or limited to one direction.
  - Each re-read dropped.
  - The as-read check dropped.
  - A refused repeat deciding again, or answered for any Approver.
  - The section dropped.
  - The stale save restored ahead of the section.
  - An isolated completion skipping the section's save.

  Once the section re-reads the interaction, dropping the consumed-interaction guard needed a new witness: a resume consuming the interaction during a section's save. One mutant survives as equivalent under the in-memory adapter: saving the interaction as first read inside the section, which shares its `params` object with the fresh read. I re-ran the standing, refused-repeat and section mutants.
- **Disclosure:** the local token, the child `parent` member, the transaction token and the handoff relay, each restored to carry the hash.
- **Record and confirmation:** 13 mutants on the GET's disclosure and on the client's reliance.
- **Request Object:**
  - 8 mutants on duplicate location and refusal order.
  - A repeated claim refused `invalid_request`.
  - No signature-first check.
- **Flags:** each creation path dropped from the Commitments condition (standing-payment dispatch needs templates, so its case is the templates case), and the Approval Ceremony member advertised under headless adjudication.

### Round 10 completion verification

- Typecheck and lint pass. With live OpenFGA, the full suite at `5b78b5929` runs 9,391 tests: 9,242 pass, 0 fail and 149 are skipped (round 10 ran 9,320, with the same 149 skipped). Evals pass. CI was green at the intermediate push `667a7d281`.
- The ledger checker passes (3,407 rows: 1,791 tested, 491 partial, 1,122 todo, 3 blocked), including `--collect` with OpenFGA reachable (no uncollected title). The family manifest, spec-versions, date-literal, canonical-digest, substrate, bundle, external-pin, core-standalone and AAuth checks pass, as does every `scripts/test-*.mjs`.
- The five edited drafts build. None introduces an unresolved or uncited reference; the three uncited references in Cross-Organization Delegation predate the round. The normative diff shows only the intended changes.
- Existing tests changed with the fixes:
  - A repeat after the code in `approval-grant-binding` now expects the same code.
  - The Request Object intake tests expect `invalid_request_object` for a repeated claim.
  - The Approval Ceremony metadata helper leaves headless adjudication off by default.
  - The issuance-only and minimal baseline tests assert that the launcher withholds the Approval Ceremony member and that both advertise Commitments.

## Round 10

[Changes since round 9](https://github.com/mcguinness/mission-bound-authorization/compare/b1dbb8af3...c3b0286fa)

This round works on Commitments, as the round 9 direction asked: `authority_hash` disclosure, `approval_event_id` and cross-domain token behavior. It adds no draft text and no OAuth extension.

**Outcome.** `mission_commitments_supported` stays withheld. Of its 15 applicable AS rows (MUST, MUST NOT and stated), 4 remain open, down from 8. Three await an owner decision (decisions 1, 2 and 4); the fourth is the flag itself.

| Member | AS rows not tested | Advertised |
|---|---|---|
| `mission_derivation_supported` | 0 of 10 | yes |
| `mission_intent_supported` | 0 of 33 | yes, without the six capabilities |
| `mission_approval_ceremony_supported` | 0 of 36 | yes, without the six creation paths or Progressive |
| `mission_commitments_supported` | 4 of 15 | withheld |
| `mission_binding_profile_supported` | 9 of 11, and the Commitments layer | withheld |

**Decisions for the owner:**

1. **Lineage anchors against the disclosure rule.** Commitments says: "An issuer MUST NOT put a commitment this document defines in an access token or in a token or grant that carries the Mission to another issuer." I listed every token the reference signs; these carry an `authority_hash`:

   | Token | What its profile says | Reference |
   |---|---|---|
   | Attenuation root | REQUIRED on the `mission` claim as a lineage anchor: "the offline chain has no other channel back to the approved Mission once the root leaves the issuer" | carries it; minted by the kernel library only, no endpoint serves it. The payments resource server requires it on an `aat+jwt` root |
   | Cross-Organization Delegation Chain hops | REQUIRED on the `mission` claim: "a disconnected verifier has no other channel back to the approved Mission" | verified, not minted, by the reference |
   | Local access token a Resource AS projects from a verified Chain | "preserve the `mission` claim invariants", which include `authority_hash`; IANA registers that claim as a location for it. The Resource AS has a channel: it establishes with the Mission Issuer that the Mission is active | carries it, under the `cross-org` capability |
   | A Child Mission's access tokens | `parent.authority_hash`, REQUIRED in "the `mission` claim of tokens derived under the child", as "lineage and audit data" | carries it, under the `child-delegation` capability (confirmed on an issued token) |
   | Transaction token, dispatch handoff grant | relay the inbound token's `mission` claim | carry what that token carries |
   | Cross-domain grant and the local tokens a Resource AS mints from one | "The issuer MUST NOT carry `authority_hash` on the grant or local tokens" | fixed this round: carry none |

   Recommended direction: keep the anchor only where the verifier has no channel back, and make the two resource-server tokens match the cross-domain local token. No reference code reads `mission.parent.authority_hash` or a cross-organization local token's `mission.authority_hash` as a requirement. The PEP forwards a present `authority_hash` to the PDP, which compares it with its view only when present. Sentences:
   - Commitments, after the prohibition: "A profile whose tokens a verifier checks with no channel to the Mission's issuer can require `authority_hash` on them as a lineage anchor; the prohibition does not apply to those tokens."
   - Cross-Organization Delegation, Local Projection: "preserve the `mission` claim invariants, including `subject`, except `authority_hash`, which the local token does not carry;". Its IANA request then names the projected token's `mission` claim as a location for `subject` only.
   - Child Delegation, appended to `parent.authority_hash`: "It is carried on the Mission record; the `parent` member of a token's `mission` claim omits it." The two `parent` examples in the claim then drop the member, and the overview's "its record and tokens carry the `parent` member" stays true.

   Kept: an offline verifier of a root or a Chain hop still has its anchor, and the record, Status, introspection and the Join Assertion still carry the commitments. The cross-organization Resource AS still establishes the Mission's state with its issuer, and the issuer still enforces the child's lineage from its records. Lost: a resource server can no longer tie a cross-organization local token or a child token to the approved Authority Set (or the Parent's) from the token alone, and the PDP's comparison of a carried `authority_hash` with its view does not run for those tokens. The reference would drop the member from the cross-organization local token and from `childMissionClaim`, with tests.

   The alternative keeps everything as built, in one sentence: "A profile can require an `authority_hash` in the `mission` claim of the tokens it defines, as a lineage anchor; the prohibition does not apply to that member." Resource servers then keep receiving a correlator for a whole approved Authority Set, which the cross-domain rule withholds. Keeping both texts unchanged makes Commitments unclaimable wherever `cross-org` or `child-delegation` is on, and so is the Binding Profile.
2. **A repeated decision after completion.** This is a base gap first: the base says a retried or duplicate delivery of one approval decision "MUST receive the outcome of the first, the same response or the same refusal". `base.approval.duplicate-delivery-outcome` stays partial for the reference, while `mission_supported` is advertised.
   - Before the code is saved, a repeat gets the first response (303 to the same resume URL).
   - After the first decision completed and its code was delivered, a repeat gets 400 `invalid_request`: the provider has dropped the interaction session. No second Mission, grant or code results.
   - Recommended: the decision endpoint answers a repeat for a completed interaction, from the same Approver, with the first authorization response (its one code, `state` and `iss`), never a second code. A replayed code that was already redeemed fails at the token endpoint as any reused code does.
   - The alternative is a base sentence that allows a refusal once the first decision has completed.
3. **No surface discloses `approval_event_id` to the client.** This gates no AS row: `commitments.confirming.read` is a client row.
   - Commitments says a client confirms the facts by reading `approval_event_id` from the Mission Record endpoint's `GET` or from introspection. The reference serves it on neither: the `GET` returns `id`, `issuer`, `state` and `expires_at`, introspection serves registered resource servers, and the minimal baseline has no introspection.
   - Recommended: add `approval_event_id` to the Mission Record endpoint's `GET` for the Mission's own client, which Commitments permits (MAY), under the base's rule for disclosing Mission facts. This is an existing surface and member, not an extension.
   - The alternative is to leave it unread, so the member would show only that the document is implemented.
4. **My classifications, to confirm.**
   - The disclosure rule covers access tokens and every token or grant presented to another issuer. The Join Assertion (`mission-join+jwt`, addressed to a consuming PDP), Status and introspection responses, and signed records and evidence are outside it. A grant presented back to the same issuer, such as the child-bound grant assertion, is outside it too.
   - A duplicate member name inside a Request Object's payload is refused `invalid_request` as a malformed Request Object, before its `authorization_details` is read. The row requires `invalid_authorization_details`, so `commitments.construction.reject-non-ijson` stays partial. Recommended: confirm that refusal satisfies the row, since no `authorization_details` value exists to refuse. The alternative is for the Request Object parser to report which claim held the duplicate.
   - `authorization_details` at the token endpoint narrows a token and is not recorded, so the I-JSON refusal applies to proposals, at every creation intake.
   - A duplicate in the Submission envelope stays `invalid_request` at Intent step 1, ahead of a faulty proposal.

**Calls carried from round 9 completion:** the page refusals left pending (an inconsistent resolver, a policy digest mismatch and a person as a workload Subject), and the launcher advertising the Approval Ceremony member with its trusted approval input. Both recommendations stand.

**Changed:**

- **Cross-domain grant.** The ID-JAG's `mission` claim carries `id`, `issuer`, `expires_at` and `subject`, and no `authority_hash`, as the cross-domain draft and Commitments require. The reference Resource AS no longer refuses a grant without `authority_hash`, and its local token omits one that a grant wrongly carries. The rule gets its own ledger row (`cross-domain.cross-domain-grant.no-authority-hash`), partial like its siblings: the reference grant is typed `oauth-id-jag+jwt`, the old transport, not `mission-carrying-token+jwt`, so the carrying-token exchange needs an integrated witness.
- **Proposals that are not I-JSON.** A proposal with a duplicate member name, at the top level of an entry or nested, is refused `invalid_authorization_details` (it was `invalid_request`). So is one holding an unpaired surrogate or a noncharacter (it was accepted), whether pushed as parameters or in a Request Object.
- **Witnesses** (tests only):
  - `authority_hash` is the same, the anchor over the recorded Approved Authority, for a full token, a token narrowed by Token Exchange and a token narrowed by refresh.
  - The server's entry commitment reproduces the Commitments draft's vector.
  - The signed discharge result binds the selected entry commitment to the Mission's id and issuer.
  - `approval_event_id` is reserved before the decision commits, is shared by retried and concurrent deliveries, and is bound to the interaction, never to the `request_uri`, the pushed request's `jti` or the client's `state`. When one `request_uri` opens two interactions, a decision on the second yields no code and no second Mission once the first completes.
- **Ledger notes.** The base duplicate-delivery row records the reference's behavior. The disclosure row names what each token builder carries.

**Proofs.** Each witness was checked by a mutant, and every mutant was killed:

- 3 cross-domain mutants: the grant carrying the hash, the Resource AS relaying the whole claim, and the Resource AS requiring the hash.
- 3 I-JSON mutants: no I-JSON check (also kills the Request Object witness), duplicates adapted, and duplicates refused `invalid_request`.
- 2 resolve-from-record mutants: the token's subset hashed, and the served projection hashed.
- 2 entry-construction mutants: a changed `typ`, and a changed `iss`.
- 2 entry-binding mutants: a signature over another Mission, and `mission.issuer` dropped.
- 5 approval-event mutants: allocation per delivery, from `state`, from the `request_uri` digest, from the pushed `jti`, and at the commit.

Reserving the interaction's identifier at the decision is an equivalent mutant, since the browser decision is held until the code is saved. Helpers wrote the commitments and approval-event witnesses; I re-ran their key mutants. One assertion had no mutant: a decision on a second interaction from one `request_uri` yields `invalid_request_uri` once the first completes. The provider library produces that refusal, not reference code.

**Noted, not changed:**

- The reference lets one `request_uri` open two interactions. Section 4 of RFC 9126 lets an authorization server allow a duplicate request from a user agent reload; once the first interaction completes, the second ends `invalid_request_uri`.
- The same signed Request Object (same `jti`) can be pushed twice.

### Round 10 verification

- Typecheck and lint pass. With live OpenFGA, the full suite at `0f555921a` runs 9,320 tests: 9,171 pass, 0 fail and 149 are skipped (round 9 ran 9,308, with the same 149 skipped). Evals pass. The four commits after it change two test files and the ledger; both files pass at `c3b0286fa`.
- The ledger checker passes (3,405 rows: 1,783 tested, 493 partial, 1,126 todo, 3 blocked), including `--collect` with OpenFGA reachable at `0f555921a` (no uncollected title). At `c3b0286fa`, `--collect` without OpenFGA leaves 183 titles uncollected, in 18 files, none of them this round's. The family manifest, spec-versions, date-literal, canonical-digest, substrate, bundle, external-pin and AAuth checks pass, as does every `scripts/test-*.mjs`.
- Four existing tests changed with the fixes. Two RAS tests that required `authority_hash` on a grant now witness its absence. A conveyed-delegation assertion now checks that the grant omits it. A RAS fixture no longer adds it by default.

## Round 9 completion

[Changes since round 9](https://github.com/mcguinness/mission-bound-authorization/compare/a9f4be816...b1dbb8af3)

This applies the direction on round 9's five decisions. It arrived as a pasted message, applied on the user's "apply", and is recorded as a direction, not an owner ruling. It adds one draft sentence and no OAuth extension.

**Outcome.** `mission_approval_ceremony_supported` is advertised on the `missionRecords` configuration where the authorization-code approval is the only creation path. Template dispatch, standing-payment dispatch, child creation, Expansion, device authorization, Deferred Mission Approval or a Progressive ceiling on the approval page withholds it. All 36 applicable AS rows (MUST, MUST NOT and stated) are tested. The minimal baseline, whose Approver authenticates at an upstream provider, and the issuance-only launcher advertise it. Every creating caller of the Mission funnel was mapped to its gate, and none escapes the list. The six capabilities and Progressive gate every creating path: the device decision, Deferred Mission Approval and its governed activation, template and standing-payment dispatch, child creation, Expansion and its carryover, and drawdown. The cross-organization, delegation, continuation and jwt-bearer exchanges create no Mission here.

| Member | AS rows not tested | Advertised |
|---|---|---|
| `mission_derivation_supported` | 0 of 10 | yes |
| `mission_intent_supported` | 0 of 33 | yes, without the six capabilities |
| `mission_approval_ceremony_supported` | 0 of 36 | yes, without the six creation paths or Progressive |
| `mission_commitments_supported` | 8 of 15 | withheld |
| `mission_binding_profile_supported` | 9 of 11, and the Commitments layer | withheld |

The Approval Ceremony rows move from 34 tested, 9 partial and 7 todo (50 rows) to 37 tested, 9 partial and 5 todo (51 rows). The applicable count falls from 37 to 36 while the rows grow from 50 to 51. `reading.approver-ends` now applies only under a capability the reference does not claim. The new activation twin applies only under `core.standing-consent`.

**Applied:**

1. **The Approver ending the Mission.** The Approval Ceremony draft now says: "Where the authorization server authorizes the resource owner to end a Mission through the Mission Record endpoint, it MUST also authorize the Approver to end that Mission." The row applies under a new ledger capability, `approval-ceremony.owner-ends-at-record`, which the reference does not claim. It stays partial: a witness shows the endpoint refuses the resource owner's Mission-bound token (Bearer and DPoP) and the Mission stays active, so the condition never arises on this configuration. The draft is unpublished, so its history entry is unchanged.
2. **Refusals no Approver can lift.** On the approval page, authority outside its source or the source's governed policy, and a source of unrecognized type, now complete the request `access_denied`. The completion goes through the authorization response, or through the device session's next poll. It creates no Mission, code or grant, and runs only after steps 1 and 2 pass, so 401, step-up and an unauthorized Approver's 403 still leave the request pending. In another account's user agent the completion is isolated, leaving that session untouched. The description is withheld from a principal #1802 does not let learn it. Every other source refusal leaves the request pending, so a later rendering can approve (an unavailable resolver is witnessed: a rendering after recovery approves). At the decision, an outage still completes `access_denied`, as the draft requires. `sources.authority-within` and `sources.refuse-unestablished` are tested.
3. **The launcher's approvals.** The issuance-only deployment document states the limitation: the launcher approves through its `svc:approver-console` service principal, so the recorded `acr` and `auth_time` are that registration's, set at boot, not evidence of a person's login.
4. **My own calls.**
   - Decision-time `access_denied`, including D37, and the restored `approver` stand as confirmed.
   - `approver_authentication` is limited to the decision paths that record it by the advertising restriction above.
   - `errors.no-mission` is split: its activation clause is now a twin row, `approval-ceremony.errors.no-mission-activation`, under `core.standing-consent` and partial. The main row is tested on the other paths.
   - `external-subject` and `codeless-creation` stand as ledger capabilities the reference does not claim.

**Calls to confirm:**

1. **Page refusals left pending.** An inconsistent resolver, a policy digest mismatch and a person as a workload Subject stay 400 pending at the page; the direction's table does not list them. Recommended: keep them pending. The person-as-Subject case depends on the Subject the rendering Approver's session selects, not on the request, so another Approver can approve the same request for a workload Subject. The resolver and digest cases are not definitive. The alternative is to complete the person-as-Subject case `access_denied` too.
2. **The launcher advertises the member.** Its approvals come from the demo's trusted input: Approver `bob`, whose `acr` and `auth_time` come from a service registration set at boot, not from a login (the stated limitation of decision 3). The authorization server records what its trusted approval input asserts, and a deployment replaces that input with its own Approver authentication. Recommended: keep the advertisement, with the limitation stated on the deployment document and on the flag row. The alternative is to withhold the member wherever headless adjudication is on, the launcher among them.
5. **Leap seconds.** Second 60 stays refused. A test witnesses the refusal for three values and shows the deadline never moves. The row's note says the reference claims no acceptance of every RFC 3339 value.

**Changed (code).**

- `DefinitiveSourceRefusalError` (`kernel/authority-source.ts`) marks the two definitive refusals.
- The approval page completes them through the decision's own completion helpers, now extracted to the top level unchanged.
- The metadata advertises the member only when none of `APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES` is enabled and Progressive is off.

**Proofs.** Each new witness was checked by a mutant, and every mutant was killed:

- 5 page mutants: no completion, an outage completing, completion before step 2, completion not isolated, and the device page completing as an authorization.
- The record endpoint admitting the owner's token.
- Second 60 normalized to 59.
- 7 flag mutants: each of the six capabilities dropped from the list, and the Progressive check dropped.

The second-60 guard overlaps the parser, which also refuses the value, so only the normalization mutant establishes that violation.

### Round 9 completion verification

- Typecheck and lint pass. With live OpenFGA, the full suite at `b1dbb8af3` runs 9,308 tests: 9,159 pass, 0 fail and 149 are skipped (round 9 ran 9,293, with the same 149 skipped). Evals pass.
- The ledger checker passes, including `--collect` with OpenFGA reachable (no uncollected title). The family manifest, spec-versions, date-literal, canonical-digest, substrate, bundle, external-pin and AAuth checks pass, as does every `scripts/test-*.mjs`. The draft builds with no unresolved or uncited reference, and the normative diff shows only the added MUST sentence.
- Two existing tests asserted that the page refusal leaves the request pending: the governed-policy refusal and the workload agent's source-ceiling step 1b. Both now assert the completion.

## Round 9

This section describes `a9f4be816`. The Round 9 completion above settles its decisions and advertises the member.

[Changes since round 8](https://github.com/mcguinness/mission-bound-authorization/compare/bce33cd9d...a9f4be816)

This round works on the Approval Ceremony on the Mission Record configuration. It records the Approver and the Approver's achieved authentication, completes the approval page's presentation duties, reports refusals at the decision as `access_denied`, and witnesses PKCE. It adds no OAuth extension and no draft text. Commitments and the Binding Profile stay withheld. The direction arrived as a pasted message and is recorded as such, not as an owner ruling. It also settles round 8's four decisions as follows:

- **Default-mode callers.** Their migration is deferred. Legacy mode is now explicit and set by the deployment.
- **Expiry on the approval page.** The Requested deadline is shown beside the Approved expiry when they differ.
- **Leap seconds.** Second 60 stays refused, and the limitation is documented.
- **`same-rules`.** Confirmed: it applies where an extension accepts direct Intent submission.

**Outcome.** `mission_approval_ceremony_supported` stays withheld. Of its 37 applicable AS rows (MUST, MUST NOT and stated), 4 remain open, down from 17 of 39. One is a blocker, two await an owner reading, and the fourth is the flag itself. A draft of the member's metadata gate sits on a local branch and is not pushed: its base predates this round's later commits, its demo tests have not run, and it needs a ledger title rename.

| Member | AS rows not tested | Advertised |
|---|---|---|
| `mission_derivation_supported` | 0 of 10 | yes |
| `mission_intent_supported` | 0 of 33 | yes, without the six capabilities |
| `mission_approval_ceremony_supported` | 4 of 37 | withheld |
| `mission_commitments_supported` | 8 of 15 | withheld |
| `mission_binding_profile_supported` | 9 of 11, and two layers above | withheld |

The Approval Ceremony rows move from 23 tested, 14 partial and 13 todo to 34 tested, 9 partial and 7 todo (50 rows).

**Decisions for the owner:**

1. **The Approver ending the Mission (`approval-ceremony.reading.approver-ends`, the blocker).** The sentence says the authorization server authorizes the Approver to end the Mission at the Mission Record endpoint, "as it does the resource owner". That endpoint admits only a client_credentials token of the record's client and an operator. No token there carries a person, and the interaction surface serves Mission requests only (#1259). Recommended: read the sentence as parity with the resource owner. The Approver may end the Mission wherever the authorization server lets the resource owner end it, and the row applies under a capability the reference does not claim. The alternatives are building a delegated token lane at that endpoint, which reverses #1259's Mission-only surface, or keeping the row open and the flag withheld.
2. **Refusals no Approver can lift.** When the approval page finds a refusal that no Approver can lift (authority outside the source or its governed policy, a source it cannot establish, a person as a workload Subject), it answers the user agent 400 `access_denied`. The interaction stays pending, and a decision answers 409 `rendering_required` (#1802). The client is never told; its request expires. Recommended: complete the request `access_denied` from the page for these refusals only, so the client learns of them. The alternative is to read the errors section as met by a request that never completes. `sources.authority-within` and `sources.refuse-unestablished` stay partial until this is settled. The decision-time refusals are witnessed.
3. **The issuance-only launcher's approvals.** A headless service principal approves there. Its recorded `approver_authentication` is therefore a constant `acr` and an `auth_time` registered at boot, not a person's login. Recommended: keep it as a stated limitation of the launcher, recorded on the row. The alternative is a browser login in the launcher.
4. **My own calls, to confirm.**
   - **A refusal at the decision completes `access_denied`.** It used to answer 403 `approval_forbidden`. This covers an Approver not authorized for the selected Subject, and a write-bearing self-approval that policy reserves to a distinct Approver (the D37 rule). The handler is shared with the device path, where such a decision now ends the session `access_denied` at its next poll. The device witness decides after the Approver's approve-for authority is withdrawn following an authorized rendering; an Approver who never rendered gets 409 `rendering_required` before the check. The page's notice and the Expansion and drawdown surfaces still answer 403.
   - **The record carries `approver` again.** #705 (D48, O-38) retired it as an alias of `approval_basis.consent_principal`. The direction requires the member, so the creation funnel commits that principal as `approver` on every path. Four tests that asserted its absence now assert the equality.
   - **`approver_authentication` names its paths.** The authorization-code and device decisions record it. Expansion is also a fresh approval (its basis is `direct`) but records none, and Deferred Mission Approval records it only when its caller supplies it. Neither is enabled on the Mission Record configuration. The row's observation now names the two decisions instead of "a direct approval".
   - **`errors.no-mission` is tested with the activation clause scoped.** For a standing activation, the witnessed refusal is a retained authentication that no longer meets the floor. No activation path evaluates account selection or a requested strength (`activation.evaluate`), and standing activation applies only under `core.standing-consent`.
   - **Two rows gated by new ledger capabilities.** `principals.injective-mapping` now applies under `approval-ceremony.external-subject`, because no approval path maps an external Subject. `leg.codeless-binding` now applies under `approval-ceremony.codeless-creation`, because the Mission Record configuration enables no creation path without a code. Both stay partial, each with its witness.

5. **The leap-second gap.** It is a note on `intent.processing.member-validation`, which stays tested. RFC 3339 Section 5.7 allows second 60 only at an actual leap second, so the refusal departs from the row only for a value naming an announced positive leap second. Recommended: keep the note. A gap row would reopen the Intent gate, and `mission_intent_supported` would then be withdrawn until the gap closes.

**Changed:**

- **Recorded approval.**
  - The Mission Record carries `approver` and `approver_authentication` (`acr` and `auth_time` as the approval surface verified them, with no `amr`, which the surface does not supply).
  - Both are written once at creation from the trusted login, never from the request's `login_hint`, `acr` or Approver-like members.
  - Neither appears in an access token's `mission` claim, a token response or introspection.
  - The Mission Record endpoint's GET does not disclose them (witnessed), which the document permits.
  - A row that predates the column records no authentication.
- **Approval page.**
  - It labels the Mission expiry the Approved expiry. Beside it, it shows the client's later Requested deadline (`expires_at`) or Requested lifetime (`mission_expires_in`), attributed to the client.
  - It shows the request as submitted (a proposal, or the `scope` values), and a statement that this authorization server narrowed the request when the derived authority is narrower.
  - Every bound it presents as a limit has an enforcer. The line saying a later tool change is refused appears only for the payments resource, whose resource server refuses a changed tool. The authorization server does not check that a resource enforces tool bindings, so a catalog for another resource would need that enforcement first.
- **Refusals.**
  - Decision-time refusals for an unauthorized Approver, a governed policy that no longer covers the authority, and an unavailable or inconsistent source complete `access_denied` with no Mission, code or grant.
  - A person as the Subject of a `service_owned` or organizational approval is refused at the page and by the kernel.
  - On the device path, the same decision ends the session `access_denied`, and a successful decision records the Approver and the surface's `acr` and `auth_time`.
- **PKCE.** The `plain` method and a missing `code_challenge` are refused at PAR. A wrong verifier is refused `invalid_grant` with no token.
- **Legacy mode.**
  - The demo client verifies `mission_intent_supported` before PAR at every issuer. It skips the check only toward an issuer that the deployment names in `legacyIssuers` (in `config/topology.json`, or `MISSION_LEGACY_ISSUERS`) and that advertises no `mission_supported`.
  - A missing member never skips the check.
  - Migrating the default-mode callers retires legacy mode. It is a prerequisite of the Binding Profile round.
- **Leap seconds.** The issuance-only deployment documents that an `expires_at` at second 60 is refused, and the Intent row records it as a note (decision 5).

**Ledger.** The re-pointed core row is `core.approval-event.approve-for-subject-authorized`: the decision answers `access_denied` where it answered 403. The Intent client row now cites the configuration test and records legacy mode as a Binding Profile prerequisite.

**Limits stated on the rows:**

- The organizational governed-policy decision case is constructed: the source resolves, at the decision, a governed policy that no longer covers the rendered authority.
- The requested-strength witnesses run on the default configuration, with an `openid` self-approval. The record test's requests on this configuration carry no `acr_values` or `max_age`, because both need `openid`, which a delegated approval refuses (D305).

### Round 9 verification

- Typecheck and lint pass. With live OpenFGA, the full suite at `a9f4be816` runs 9,293 tests: 9,144 pass, 0 fail and 149 are skipped. Evals pass.
- The ledger checker passes, with `--collect` against vitest's collected titles while OpenFGA is reachable (no uncollected title). The family manifest, spec-versions, date-literal, canonical-digest, substrate, bundle, external-pin and AAuth checks pass, and so does every `scripts/test-*.mjs`.
- The first full run found four older tests asserting that the record has no `approver`, and a child record returned without the member its read carries. The creation funnel now commits it, and those tests assert the equality.
- Each new behavior has a mutant that establishes the violation and fails its test:
  - the recorded members, the funnel, and the decision's authentication input on the device path;
  - token, introspection and GET non-disclosure;
  - the approve-for check at a device decision after a withdrawn authority (a Mission is created);
  - the presentation, refusal, PKCE and legacy-mode behaviors.

## Round 8

[Changes since round 7](https://github.com/mcguinness/mission-bound-authorization/compare/15d47711f...bce33cd9d)

This round completes Mission Intent on the Mission Record configuration and advertises `mission_intent_supported` there. It keeps Intent mandatory in the reference binding, leaves the base Intent-free, and adds no OAuth extension and no draft text. The direction arrived as a pasted message and is recorded as such, not as an owner ruling.

**Outcome.** Every applicable Intent AS row (MUST, MUST NOT and stated) is tested: 0 of 33 open, from 23 of 32. The configuration advertises the member wherever no enabled capability adds another path that accepts the Submission envelope directly. Template dispatch, standing-payment dispatch, child creation, Expansion, device authorization and Deferred Mission Approval each withhold it. The issuance-only launcher, the only shipped composition that sets `missionRecords`, advertises it.

| Member | AS rows not tested | Advertised |
|---|---|---|
| `mission_derivation_supported` | 0 of 10 | yes |
| `mission_intent_supported` | 0 of 33 | yes, without the six capabilities |
| `mission_approval_ceremony_supported` | 17 of 39 | withheld |
| `mission_commitments_supported` | 8 of 15 | withheld |
| `mission_binding_profile_supported` | 9 of 11, and two layers above | withheld |

The Intent rows move from 10 tested, 21 partial and 9 todo (40 rows) to 34 tested, 7 partial and 2 todo (43 rows). The open rows are client, verifier and SHOULD rows, and the two other-paths rows below.

**Decisions for the owner:**

1. **Default-mode demo client toward the default configuration.** The demo client now discovers before every PAR. It requires `mission_intent_supported` when it requires the profile or the issuer advertises the base. Toward an issuer that does not advertise the base (the default configuration, which advertises no layer member), it still sends `mission_intent` without the member. That is the one place a client sends `mission_intent` unverified. Recommended: track it with the binding migration, which retires the default configuration's Mission path. The alternative is migrating every default-mode caller (the stack, request-intake and console tests, the demo server, the MAS pilot console) to the Mission Record configuration now.
2. **`expires_at` on the approval page.** It stays among the Intent's other members in the client's attributed text. The effective Mission expiry is shown with the authority. Should the Intent's `expires_at` also appear beside the authority as a ceiling?
3. **Leap seconds.** `expires_at` with second 60 is refused. RFC 3339 allows it; this server's clock cannot represent one. Keep or admit?
4. **`intent.other-paths.same-rules` reclassified on my own call.** The direction reclassified `path-definition`. `same-rules` describes the same other paths, so both now apply under a new ledger capability, `intent.direct-submission`, where a deployment enables one. Both stay partial: `path-definition` is evaluated against device authorization (one clause untested, `device-authorization.binding.lifetime-ignored`), and child creation, Expansion and template dispatch are not yet evaluated.

**Changed:**

- **Audience bound.** Code redemption, refresh and the base's Token Exchange refuse, with `invalid_target`, a token for an audience outside the recorded `target_resources`. The check runs with the base's audience checks at code redemption (the code stays usable), after issuance gating at refresh, and at the opening of the exchange's subset step. A request outside both the bound and the subset rule gets `invalid_target`. The entry type defines no recipient member, so the bound is exact membership. Three test files now list the audiences their tokens are issued for, and one assertion moves to the Intent refusal, since a client identifier cannot be a target.
- **Submission intake.** An envelope with an unpaired surrogate or a noncharacter is refused in both carriages. So are form bytes, percent-encoded or raw, and Request Object payload bytes that are not UTF-8. `expires_at` is held to RFC 3339, `purpose` to an absolute URI, `goal` to 4096 code points. Entries of a deployment-defined type are bounded by every `locations` value and by `resource`, and one naming no resource is refused `invalid_request`.
- **Approval page.** `target_resources` appears directly after the derived authority, labelled as the limit on the resources it can name. `goal` and `task_bounds` are escaped, attributed client text in `goal_lang`, with `task_bounds` labelled as enforced by no party. Bidirectional controls show as code points. Confusable characters are not mitigated (SHOULD, partial).
- **Discovery.** The issuance-only client verifies `mission_intent_supported` before PAR; the demo client as in decision 1.
- **Deployment documentation.** The issuance-only deployment states how long it keeps a Mission Record and its recorded Intent after the Mission ends.

**Ledger corrections as directed:**

- `intent.other-paths.path-definition` is a duty on an extending specification, evaluated against the extension that enables a direct-submission path.
- `intent.record.retention` is witnessed from the store after an operator end, a refresh-token revocation and a recorded expiry, independent of disclosure through GET.
- New rows: `purpose` never supplies, widens or relaxes authority; `goal_lang` renders the client's text; `submission_evidence` is present only with evidence.

**Witnessed without implementation change:** the front-channel refusal and the redeem-time ignore (both from oidc-provider), the not-a-Mission-request refusal, late approval at `expires_at` and one second later, candidate omission, and no `submission_evidence` without evidence.

**Limits stated on the rows:**

- The late-approval refusal has four independent guards, so only their joint removal fails the test.
- The total size bound that refuses at PAR is the 56 KiB form bound, checked before client authentication; the envelope's own byte bound sits above it and cannot be reached there.
- On this configuration an expired Mission is observed as expired on read; the expiry witness records the ending through the kernel.
- The present case of `submission_evidence` is witnessed on the default configuration with Request Provenance evidence; the Mission Record configuration supports no evidence type.
- The Expansion deferral page still shows the whole successor Intent as JSON. It is not served without Expansion.

### Round 8 verification

- Typecheck and lint pass. With live OpenFGA, the full suite at `bce33cd9d` runs 9,261 tests: 9,112 pass, 0 fail and 149 are skipped. Evals pass.
- The ledger checker passes, with `--collect` against vitest's collected titles. The family manifest, spec-versions, date-literal, canonical-digest, substrate, bundle, external-pin and AAuth checks pass, and so does every `scripts/test-*.mjs`.
- Each new behavior has a mutant that establishes the violation and fails its test: the audience bound, intake, the approval page, the witnesses, `purpose`, the member's conditioning and complement, and both client checks. Survivors by design: the envelope byte bound and the form bound each alone (each covers the other), and any single late-approval guard (four overlap).

## Round 7

[Changes since round 6](https://github.com/mcguinness/mission-bound-authorization/compare/109ee6a65...15d47711f)

This round follows the direction on round 6's open decision. It moves the evidence onto the layer rows, keeps each layer member only where the implementation earns it, and withholds the rest. It adds no extension. The direction arrived as a pasted message and is recorded as such, not as an owner ruling.

**Owner decision: Intent is required but not advertised.** With `missionRecords` set, the AS refuses a Mission request without `mission_intent`, as the binding's Mission request rule requires. It no longer advertises `mission_intent_supported`. Intent says a client sends `mission_intent` only to a server that advertises it, so a client that follows both documents cannot make a Mission request there. The issuance-only walkthrough now does exactly that: it sends `mission_intent` to a server that does not advertise it. The options:

1. Implement the open Intent requirements so the member is earned (recommended, as round 8).
2. Accept a request without `mission_intent` on that configuration while Intent is unadvertised.
3. Keep both and record the gap.

**Layer members.** Each member declares that the AS implements the whole document. The release rule is that every applicable AS row (MUST, MUST NOT and stated) is tested.

| Member | AS rows not tested | Advertised |
|---|---|---|
| `mission_derivation_supported` | 0 of 10 | yes |
| `mission_intent_supported` | 23 of 32 | withheld |
| `mission_approval_ceremony_supported` | 17 of 39 | withheld |
| `mission_commitments_supported` | 8 of 15 | withheld |
| `mission_binding_profile_supported` | 9 of 11, and the three above | withheld |

The Approval Ceremony count leaves out the six activation rows, which apply only where standing consent runs.

**What the reference does not meet.** Each item is stated in its row's note:

- The Mission Record has no `approver` or `approver_authentication` member. The record endpoint serves none of the four Approval Ceremony members, and the Approver cannot end a Mission there.
- A Submission envelope with a lone surrogate (`{"goal":"\ud800"}`), which is not I-JSON, is accepted at PAR.
- Duplicate member names in a Mission proposal are refused with `invalid_request`. Commitments asks for `invalid_authorization_details`.
- The cross-domain grant and the cross-org token carry `authority_hash`. Commitments keeps its commitments off tokens that carry a Mission to another issuer.
- The record endpoint does not serve `approval_event_id`, so a client has nothing to read there.

**Specification questions (not changed):**

- An entry that names no resource: Intent asks for `invalid_request`; the reference, under the proposal rules, gives `invalid_authorization_details`.
- The device client checks the retired `mission_bound_authorization_supported`. The device draft names `mission_binding_profile_supported`, which a device-enabled AS never advertises.
- Whether a prefix entry "names" a sibling audience for the Intent audience bound. No test witnesses that bound on direct code redemption, refresh or Token Exchange, and the rows say so without claiming the paths fail it.

**Fixed:**

- **Ledger.** The 136 layer rows move from 2 tested, 9 partial and 125 todo to 54 tested, 53 partial and 29 todo. The binding rows keep their citations.
  - One reader mapped each clause to the cited assertions. A second reader rechecked the 52 rows the first marked tested and downgraded three.
  - One of the three, `derivation.mapping.no-match-refused`, is tested again on a new test for the arm it lacked.
  - Five more Derivation rows reach tested on this round's tests, which a second reader did not see; each has a mutant.
  - A review of the merged notes restored content the mapping had overwritten, returned two rows to partial (`commitments.approval-event.bind-interaction`, on its recorded surviving mutant, and `binding-profile.choices.withhold-flag`, which holds only because nothing advertises the member), and wrote the verified gaps onto the rows that stayed todo.
- **Derivation on the Mission Record configuration.**
  - A request without `authorization_details` derives exactly the configured mapping's entries for the Intent's targets. The page shows them and no proposal, and the Mission records them.
  - The goal, `task_bounds` and `purpose` leave the set unchanged.
  - A mapping sent outside `authorization_details` is not used.
  - Unlisted targets, and scope-keyed candidates that the Intent's `target_resources` removes entirely, are refused with `access_denied` at the page and at the decision. No Mission is created.
  - A mixed proposal is refused with `invalid_authorization_details` in both carriages and never repaired.
  - The recorded `proposal_hash` is the implied value, and the token's `mission` claim carries no proposal.
- **Metadata.** The configuration withholds the four members, and its metadata tests assert that they are absent.
- **Demo client.**
  - Base discovery is now separate from profile discovery, and the issuance-only walkthrough uses base discovery.
  - A client that requires the profile stops before PAR without Mission Intent, or without Derivation when it omits `authorization_details`.
- **Creation paths.** An audit of every Mission creation path found that the profile's capability exclusion list was complete. The flag failed on the code path itself, so the list goes with the flag.

**Checked and left as they are:**

- Demo client discovery stays opt-in. Every default-configuration call site runs against a server that advertises no layer member: five test files, the demo server and the MAS pilot console. Making discovery mandatory is a migration item.
- Most layer witnesses run on the default configuration. They are cited only where the Mission Record configuration runs the same code; the mapping recorded the shared function for each such row.

**Round 7 verification:**

- Mutants, all killed by the new or changed tests:
  - Derivation: an unfiltered lookup; a goal, `task_bounds` or `purpose` that widens the set; the wrong no-match code; a request-supplied mapping; a mixed proposal repaired by both proposal checks; scope-keyed candidates left unbounded; a persisted `proposal_hash` that differs, with its read check relaxed; and a `mission` claim carrying `proposal_hash`.
  - Metadata: Intent or the profile advertised again, and Derivation dropped.
  - Client: each check removed, and the Derivation check run even with a proposal.
- Three mutants established no violation and are not counted: a provider-only repair (the kernel and oidc-provider still refuse), and two `proposal_hash` changes that persistence overwrites with the implied value.
- Full suite at `15d47711f` with live OpenFGA: typecheck OK, lint clean, 9,210 tests, 9,061 passed, 0 failed, 149 skipped; evals at 100% containment.
- `check-conformance-manifest --collect`: OK, 3,400 requirements (1,741 tested, 514 partial, 1,142 todo, 3 blocked). Every repository check script passes.

## Round 6

[Changes since round 5](https://github.com/mcguinness/mission-bound-authorization/compare/55669e3d9...109ee6a65)

This round reviews `55669e3d9` and fixes what the review found. Rounds 4 and 5 were pushed under the same git identity as these commits, from a session working in a shared scratch worktree. They are recorded as pushed work, not as owner rulings.

**Owner decision: layer metadata (not changed).** With `missionRecords` set, the AS advertises:

- `mission_intent_supported`;
- `mission_approval_ceremony_supported`;
- `mission_commitments_supported`;
- `mission_derivation_supported`;
- `mission_binding_profile_supported`, in the code-only configuration.

The Binding Profile defines its flag as implementing every required composed document. The layer rows are almost untested:

| Layer | Rows tested |
|---|---|
| Binding Profile | 0 of 17 |
| Intent | 1 of 40 |
| Approval Ceremony | 1 of 50 |
| Commitments | 0 of 18 |
| Derivation | 0 of 11 |

Most of this behavior is tested through the binding's rows (234 tested). **Recommendation:** move that evidence onto the layer rows before these flags ship. Until then, the flags claim more than the ledger shows.

**Fixed:**

- **Operator DELETE during an outage.**
  - The record endpoint removed the provider grant before answering, inside its error handler. With grant storage failing, which also stops token issuance, a `DELETE` answered 503 for a Mission it had already ended, and a retry answered 503 again.
  - The committed ending now answers 204. Grant cleanup is best effort, and a later `DELETE` finishes it.
  - The new test makes the grant store fail and shows that the lineage cannot refresh. It ends the Mission with two `DELETE`s that both answer 204. After the store returns, the lineage is refused with `mission_error`, and a later `DELETE` removes the grant.
  - `base.management.operator-delete` cites the test.
- **`Accept`.**
  - The endpoint compared `Accept` as one exact string. So `application/json, */*`, `application/json; charset=utf-8` and common library defaults received 406.
  - It now reads the media ranges and their `q` values. It serves JSON when a range admits it, the signed response only when the signed type is the only range, and 406 otherwise.
  - New Status row `status.request.no-preference-json`: "With no representation preference the endpoint returns the base JSON."
- **Lifetime rows.** The binding paragraph on the Mission request lifetime came in with this PR and had no rows. It now has four:
  - both inputs required, `partial`: the default configuration still accepts a missing lifetime;
  - the lifetime runs from approval, `tested`;
  - the earlier of the lifetime and the Intent's expiry bounds the Mission, `tested`;
  - the lifetime is bound to the submission, `partial`: completion of submission by another party is not exercised.

  The new test fixes `Date`, approves 30 seconds after the push and checks both bounds exactly. The older test drops its real-clock lower bound (D1091).
- **Revoke witness.**
  - `core.revocation.authorized-revoker` had lost its witness that the Mission's own client is refused revocation; the replacement test exercised suspension.
  - A new test serves Lifecycle revoke without the record endpoint. The Mission's own client, which holds no lifecycle grant, gets the not-found response an unknown Mission gets. The console's revoke then ends the Mission.
  - The test also backs `status.lifecycle.direct-client-grant`.
- **RFC 7009 event.** The refresh-revocation test now compares its committed event with the one a record `DELETE` commits: same members, prior state, state and termination reason.
- **Handoff test.**
  - Renamed to name "the account the task configures".
  - A comment says the account comes from the Dispatcher's own task configuration, never the Dispatch response, and that the Agent's checks are the test's model of an Agent.
  - Its two Template rows stay `partial`.
- **Demo client.** Redemption now requires the pushed request in its type, and the fallback that could no longer run is removed.

**Checked and left as they are:**

- **Refresh after an operator `DELETE`.** It gets a plain `invalid_grant`, because `DELETE` destroys the grant. The base allows this: `mission_error` applies while the server "still recognizes" the token. The legacy Lifecycle revoke does the same. When cleanup fails, the refresh is refused with `mission_error`.
- **Legacy Lifecycle revoke.** It still waits for grant cleanup before it answers, the pattern fixed on the record endpoint. It goes away with the legacy routes.
- **Status RFC 7009 rows.** Three rows sit behind the `status.rfc7009-mission-coupling` capability (D649). Status's list of optional capabilities doesn't name it, and the base makes the coupling unconditional. Whether the capability should remain is a modeling question for the owner.

### Round 6 verification

- **Mutations.** Each of these broke the new or affected test:
  - waiting on grant cleanup before answering `DELETE`;
  - matching `Accept` exactly;
  - removing the lifetime ceiling;
  - removing the missing-lifetime refusal;
  - removing the lifecycle grant check, after which the Mission's own client could revoke.
- **Suite.** With live OpenFGA at `109ee6a65`: 9,203 tests, 9,054 passed, 149 skipped, none failed. Typecheck, lint and evals (100% containment) passed.
- **Ledger.** 3,400 requirements: 1,689 tested, 470 partial, 1,238 todo, 3 blocked. `--collect` with OpenFGA reachable finds every cited test.
- **Checks.** All 8 repository script test files and the family, pins, bundle, digest, substrate, date and AAuth checks pass. `DRAFTS.md` is regenerated. No Internet-Draft source changed.

## Round 5

[Changes since round 4](https://github.com/mcguinness/mission-bound-authorization/compare/c4e8e7d7a...55669e3d9)

- **Independent input.** The [loopback example](src/demo/test/bounded-work/README.md) runs two simultaneous approvals using an issuer-signed instruction and a holder-signed Request Object. It verifies the exact input in the approval interaction, narrows and refreshes, and withdraws by instance or mandate under both JWT and introspection validation. It implements a subset of [Intent Token Pattern B](https://datatracker.ietf.org/doc/html/draft-chen-oauth-agent-intent-token-05#section-4.2). There is no new OAuth confirmation parameter.
- **Reference issuance.** The [issuance-only deployment](src/docs/issuance-only-deployment.md) and minimal baseline select the record endpoint through `missionRecords`. Form and signed PAR enforce the requested lifetime alongside the Intent and rendered ceilings. OAuth and OpenID discovery expose the base and record endpoint. The issuer-wide profile declaration is limited to the code-only configuration. The client checks the expected task and account before use and attempts cleanup on missing or mismatched confirmations.
- **Read and end.** Client credentials tokens target the record URL. The implementation separates read and end scopes and owner policy from operator authentication. DELETE accepts a separate Basic operator and preserves prior termination. A Status-enabled configuration signs GET responses, restricts audience projections and refuses Lifecycle POST revoke. The issuance-only deployment advertises refresh revocation and verifies one version change and one event across repeated revocation and DELETE. The provider refuses revocation of an individual JWT.
- **Handoffs.** A signed application message binds the Dispatcher, selected Agent, grant digest, issuer, Mission, Intent and independently expected account. The independent two-issuer tests retain unresolved preparations during simulated unavailability, authenticate recovery of the exact result and refuse recovery after containment.

### Round 5 verification

- Live OpenFGA suite with 9,050 passed, 149 skipped and no failures out of 9,199. Typecheck, lint, evals, the spec-version and date checks, all 143 repository tests and the manifests passed. No Internet-Draft source changed. The existing substrate inventory digest warning remains.
- The ledger tracks 3,395 requirements with 1,686 tested, 468 partial, 1,238 todo and 3 blocked. Negative runs exercised lifetime omission, split parameters, ceiling equality, omitted profile discovery, missing confirmations, operator and owner checks, signing, scope, POST revocation and issuer unavailability.

## Round 4

[Changes since round 3](https://github.com/mcguinness/mission-bound-authorization/compare/794a8c8be...c4e8e7d7a)

- **Recovery.** Expansion keeps the original audience. It returns the stored token only while its entries and scope remain permitted. A replacement counts once and becomes the recorded delivery. Removing the original target prevents recovery. The two-resource test detects M2, which returned the whole issuable set instead of the token's entries.
- **Handoff.** Keep Template step 4. The exchange checks the Mission before subject expiry. JWT bearer redemption checks the assertion first. The base bounds each redemption by the grant and current authority, distinguishes grant validity from the lifetime of issued credentials, defines the refusal signals, and requires inactive introspection at a resource server.
- **Account checks.** Template and Child require an independently expected local account when one exists. Only explicit Approver selection permits attaching the returned pair without a prior account. Dispatch already carried both confirmations on first delivery and recovery. Its example and tests cover both.
- **Registration.** The OAuth Mission Members registry covers the companion additions and extra locations. The binding uses that registry. The changes add no OAuth parameter, token type or error code.
- **Continuation.** The ICA bounds ID-JAG expiry. No positive whole second means no reservation, hop or derivation.
- **Dispatch.** Fingerprints include the requested scope set, preserving case and distinguishing omission. Older fingerprints cannot establish the original scope and fail comparison. A mismatch returns `invalid_request`.
- **Receiving issuers.** The RAS and cross-organization projection require an authoritative, synchronous release decision after signing. The demo uses the origin kernel. Revocation prevents release even with a valid signed grant or fresh chain observation. Offline direct invocation retains its separate rules.
- **Siblings.** A recognized unreplaced token under an ended Mission gets the ending reason after presenter verification. An unknown token gets bare `invalid_grant`. The tests distinguish retained and discarded siblings.

### Round 4 verification

- With live OpenFGA, all 529 test files passed. Of 9,191 tests, 9,042 passed and 149 were skipped. Typecheck, lint, evals, spec versions, date scan, all 143 repository tests, the 17 edited draft builds and manifest checks passed.
- The ledger contains 3,395 requirements, with 1,673 tested, 472 partial, 1,247 todo and 3 blocked. The existing substrate inventory digest warning remains.
- Verified negative cases include the two-resource recovery response, target changes, revocation at release, scope changes, omitted confirmations, wrong account, introspection disclosure and loss of the sibling diagnostic.
- Rotation uses elapsed age from initial issuance. A 365-day or 450-day lineage can rotate at 70 percent before the 365.25-day cutoff. A 730-day lineage crosses that cutoff first. Tests cover authenticated client binding and revocation in all three cases.
- The synchronous release hook is an in-process reference integration. Distributed authority coordination, partitions and recovery remain integration work. The independent client exercises confirmation semantics separately from the authenticated task channel.

## Earlier review history

## Round 3: D1383 to D1386

### Token types for an exchange and grants for another client (D1385, D1386)

The base text is the text D1386 approved with its three corrections:
- **Other Token Types.** An exchange's subject or issued token can be a type a specification defines. That specification defines the token's purpose, presenter and recipient, proof, authority, lifetime, replay handling and lifecycle. `subject_token_type` MUST identify the presented credential's type. The server verifies that the credential is of that type and that this exchange accepts it in that role, and refuses a type it does not support.
- **Grants for Another Client.** A grant names one client that can redeem it and MUST NOT authorize access to a protected resource. It is bound to that client, not to the requester's proof key. At issuance, the defining specification's entitlement check replaces step 2, and the requester still proves possession of the subject token. At redemption, the server authenticates the named client by a method it relies on, verifies its proof, and binds each access token it issues to that proof's key. Issuance gating applies at both requests. The subset rule judges a grant's entries by their approved resource audiences, which the recipient never replaces or expands.

Wire forms (the binding and Template define these; the base names none):

| Operation | `subject_token_type` | `requested_token_type` | Response |
|---|---|---|---|
| Narrowing | access token | access token | access token |
| Designation | access token | `urn:ietf:params:oauth:token-type:mission-designation` (`audience` names the delegate) | designation, `token_type` `N_A` |
| Delegated exchange | `mission-designation` | access token | access token bound to the delegate's key |
| Dispatch Handoff | access token | `urn:ietf:params:oauth:token-type:mission-dispatch-handoff` | handoff grant, `token_type` `N_A`, redeemed by JWT bearer (RFC 7523) |
| Child creation | access token | `jwt` | unchanged |

- `audience` never selects designation; in a request for an access token it names the target of a self-exchange. A conflicting or unsupported selector is refused `invalid_request` before anything is read or counted.
- `mission_dispatch_handoff` is removed. The binding registers the designation URN and the Template registers the handoff URN (RFC 6755 registry).
- Template steps 1 and 2 of the handoff exchange, and a Mission without the `template` lineage member, answer `invalid_request` with neither Mission member (A). So does a subject token that is no longer valid. The Template checks this in a new step 4, after the instance's state, as the base orders it.
- **Lifetimes.** A delegated token expires no later than its designation. A handoff grant expires no later than the Dispatcher's subject token and the instance's `expires_at`. The grant's `exp` bounds only when it can be redeemed; the tokens issued at redemption follow the instance's issuance rules (D1386 closed the redeemed-credential finding).
- **Negative tests D1386 asks for**, by grant:

| Category | Designation | Handoff grant |
|---|---|---|
| Mismatched token types | a designation presented as an access token is refused; an access token presented as a designation is refused | any `subject_token_type` other than access token is refused; a handoff grant presented as a subject token, under its own type or as an access token, is refused and stays redeemable |
| Unsupported combinations | another exchange's selector or `request_refresh_token` on a designation or redemption is refused before anything is read | every conflicting selector is refused and never falls through |
| Wrong recipients | a client the designation does not name cannot redeem it; a designation naming the requester, an issued audience or an RS alias is refused `invalid_target` | a client the grant does not name is refused and the grant stays redeemable; `audience` never changes the recipient |
| Source expiry | the delegated token ends with the designation and the presented token; a source or designation expiring during the checks is refused; an expired presented token or designation is refused for its expiry under an active Mission and with `mission_error` under a revoked one, and for its expiry before the subset rule | the grant ends with a subject token that expires first and is not redeemable after it; a subject token with no `exp`, or with under one second left, is refused; under a revoked or expired instance an expired subject token gets the instance's `mission_error` |
| Resource use | an RFC 9068 audience check rejects a designation; introspection reports it inactive with no Mission data | an RFC 9068 check rejects the grant; introspection reports it inactive with no Mission data |

### Other D1383 findings

- **Durable revocation (P0).** The `grant.revoked` listener records the accepted revocation in the kernel before the `revoked` transition and has no blanket catch, so a request it cannot record fails and RFC 7009 is not answered as done. Every read observes a Mission with a recorded request as terminated `revoked`, and the next read commits it. At child creation, Expansion and the handoff exchange, a subject token's issuance record and grant liveness are checked after the Mission gate, so an ended Mission keeps its `mission_error`.
- **Long Missions (P1, D1384).** A lineage refresh token lives to the Mission's `expires_at`; the 14-day lifetime and L9 are gone. A 30-day Mission refreshes on day 15.
- **The last second (G, D1384).** When an active Mission has under one second before `expires_at`, the AS refuses because of the request: `invalid_request` at a Token Exchange and `invalid_grant` otherwise, with neither Mission member. A refused refresh keeps its refresh token, and a refused code redemption keeps its code. A refused handoff redemption releases its grant.
- **Fixture approvals (P1, I).** The independent fixture keys an approval on its own interaction. Opening a pushed request consumes its `request_uri`.
- **F.** The binding requests the token-endpoint registration of `temporarily_unavailable`; Issuance Grant cites it.
- **D: confirmations on every redemption.** Every child redemption and every Dispatch Handoff redemption carries `mission_intent_hash` and `mission_subject`. So a child or Agent that missed an earlier response confirms both from a later one. The Dispatcher passes the Agent the submitted Intent and the expected local Subject over their authenticated channel, and the Agent verifies both before use. D1378 ruling 4's first-only rule and the release bookkeeping behind it are gone. The handoff witness compares the hash with the Intent the Dispatch submitted.
- **D1380 lineage witnesses.** A new `lineage-siblings.test.ts` witnesses two live refresh tokens of one lineage. Each refreshes and revokes none; an RFC 7009 revocation of one, or replay of a rotated one, ends the Mission and refuses the other.

### Base step order at the designation, the delegated exchange and the handoff (cold read)

The base checks issuance gating (step 4) before the subject token's own validity (step 5), "so a Mission that has ended takes precedence over the token's own expiry or revocation". Three exchanges that take or issue another token type had these steps in the wrong order:
- The Dispatch Handoff, the designation and the delegated exchange refused an expired subject token (or designation) at verification, before the gate.
- The designation and the delegated exchange also checked the source grant before the Mission's lifecycle.
- The handoff answered a revoked grant with `invalid_grant`, not `invalid_request` as A requires.

Each now verifies everything but expiry first. It then applies the gate, then the token's expiry, then its grant. Each failure of the token's own validity is refused `invalid_request` with neither Mission member. Narrowing already worked this way. Child creation and Expansion are creation paths, outside this rule, so they are unchanged.

The new tests cover two cases:
- An expired, last-second or grant-revoked subject under an active Mission is refused for itself.
- The same token under a revoked or expired Mission gets its `mission_error`, and an expired token whose subset would also fail is refused for its expiry.

Nine mutants were killed: removing the expiry deferral, the expiry check or the order at each exchange, and restoring the handoff's old code.

### Lifetime audit beyond the findings

| # | Path | Disposition |
|---|---|---|
| 6 | ICA to continuation ID-JAG ignored the assertion's `exp` | Fixed: the ID-JAG expires no later than the assertion. An assertion the 30-second clock tolerance admits with under one second left is refused `invalid_request` before it is reserved, a hop recorded or a derivation counted. Without that refusal the exchange signed an already expired ID-JAG and counted it. No draft sentence binds this: Continuation clamps only to the Mission's `expires_at`, and the base's carrying-token rule names an access-token source. **Question:** should Continuation say the ID-JAG expires no later than the presented assertion? |
| 7, 10 | Child grant and Expansion successor capped only by the Mission | Creation paths, outside the base's Token Exchange section, which governs exchanges that preserve the Mission ("A request for a new approval carried in the same grant type is a separate creation path"). Child Delegation says the subject token's expiry "MUST NOT gate the commit". No change. |
| 10 | Expansion's completing responses lacked `issued_token_type` | Fixed on the poll, the drawdown and both recovery forms, as the Expansion and Progressive examples show. |
| 11 | Expansion recovery replayed a stored token whatever containment had removed, and its body stated the issuable set, not the token's entries | Fixed. **My decision, for confirmation:** Expansion's recovery bullets gain the Template's rule. A still-valid credential is returned only while it carries no authority the successor has since lost; otherwise recovery mints a fresh one. Kept guarantee: a retry never delivers contained authority. Enforcer: the recovery path compares the stored token's entries with what a token issued now would carry. Loss: a retry after containment counts one derivation. |

### H: deleted tests reconciled (D1383)

The 33 titles deleted in round 2 (listed under "Earlier rounds") map to surviving guarantees as follows. Witnesses are AS test files at their line on the round-2 head.

| # | Deleted title (short) | Surviving guarantee | Witness |
|---|---|---|---|
| 1, 2 | Equivalent token recovers (completed, crash window) | an equivalent token recovers the same creation | async-delegation:800 |
| 3, 4 | Narrower token refused (completed, crash window) | a narrower token never recovers broader authority | async-delegation:894 |
| 5 | Reuse wipe ends one family | reuse ends the lineage, siblings included; other Missions usable | child-lineage-refresh:429, lineage-siblings |
| 6 | Provider grant lost | retired: Dispatch recovery re-mints under a new grant | dispatch-delivery-grant:212 |
| 7 | Concurrent first requests | one creation per `creation_request_id` | creation-idempotency:360 |
| 8 | Crash resume | a failure after binding resumes the same lineage, counted once | dispatch-handoff:831 |
| 9 | Lost-response retry | the same creation returned, counted once | creation-idempotency:288 |
| 10 | Missing `creation_request_id` | refused on the surviving creation paths | creation-idempotency:405 |
| 11 | Retry after the refresh token was consumed | refusal retired (recovery adds a token, D1380); no second lineage, nothing counted | dispatch-delivery-grant:250 |
| 12 | Same id, other fingerprint | `invalid_request` | creation-idempotency:390 |
| 13 | Refresh with no `resource` | target audience and a rotated token | child-lineage-refresh:417 |
| 14 | One count across N refreshes | each refresh counts once | child-lineage-refresh:459 |
| 15 | Refresh token to `expires_at` past 14 days | D1384: every lineage refresh token lives to `expires_at` | mission-grant-lifetime |
| 16 | Revoke, then refresh fails | revocation refuses every refresh token of the lineage | lifecycle-revoke-only:260, lineage-siblings |
| 17 | Expiry ends the family | a terminal path other than revocation refuses refresh | refresh-precheck:315, the G tests |
| 18, 21, 28 | Retired inputs (handle audience, resource-audienced token, self-dispatch async exchange) | refused before the subject is read, no member, nothing recorded | narrowing-exchange:683 |
| 19 | Retry when suspended or revoked | a lifecycle refusal on narrowing carries its member and counts nothing | narrowing-exchange:1205 |
| 20 | Recovery revalidates the handle | a retired input never replays; the exchange stays sender-constrained | narrowing-exchange:683, :1132 |
| 22, 23, 26 | Handle minting, audience, async off | an own-client audience selects no operation | narrowing-exchange:644, retired-delegation-grants:345 |
| 24 | RFC 7009 on a family refresh token | revocation blocks redemption and designation and inactivates delegated tokens; siblings end | delegation-exchange:491, refresh-settlement:473, lineage-siblings |
| 25 | Backing-chain cycle | grants checked live directly; retired kinds refused | delegation-exchange:877, retired-delegation-grants:345 |
| 27 | Dispatch retry with a narrower token | the handoff is bounded by the presented token | dispatch-handoff:1111 |
| 29 | One family destroyed | ending one Mission leaves others usable | child-lineage-refresh:346 |
| 30 | Family exempt from the cap | at the cap a refresh is refused and nothing consumed | refresh-precheck:247 |
| 31, 32 | Scope in the family fingerprint | retired; see question 5 | none |
| 33 | Narrower family ceiling | a refresh is bounded by grant, ceiling and scope | token-request-rar-narrowing:266, :286, dispatch-delivery-grant:412 |

Family-store unit cases: the grant index (S1, S2) and isolation (S6) keep witnesses (async-delegation:1254, child-lineage-refresh:346). S3 to S5 are retired: liveness now follows Mission state, and `continuation-durability` keeps the in-transaction write for handles. The four guarantees D1383 requires all have witnesses:
- grant liveness;
- isolation across Missions and across sibling refresh tokens;
- revocation;
- authority bounds.

### Survivors and limits this round

- **M2 was resolved in round 4** with the two-resource witness described above.
- The handoff-exchange refusal of a mistyped subject is tested by its outcome; disabling only that refusal changes only the message.
- The mint's grant-liveness check in `mintMissionAccessToken` is reached only from recovery, which runs the same check first, so its mutant is equivalent.
- A last-second refusal at the handoff redemption releases the grant; no test covers it. The child-bound grant has no single-use check (as before).
- At child creation and Expansion, an exact retry recovers before the subject token's checks, as Expansion's lookup order requires.
- `base.exchange.subject-token-type` (a client duty) and `base.exchange-types.definition` (a duty on specifications) are `todo`; `base.exchange-types.exchange-rules-apply` is partial.

### Cold read of round 3

An opus cold read of the base, binding, Template, Child and Expansion at the round's head returned 13 findings.

**Fixed in this round:**
- Base step order at the three exchanges (finding 3; above).
- Template: step 1 now names the signature and type, a new step 4 checks the subject token's own validity after the instance's state, the Dispatcher's inputs travel "together with the handoff grant", and a missed response is confirmed "from the redemption of a later handoff grant", since a grant is single-use (findings 3 and 12).
- Child: "The first such response" and "confirms the Intent and Subject" (finding 10).
- Binding: the lifetime pointer said Derived Token Lifetime "recommends keeping short", which that section does not say; the policy is now "limited as" that section states. The designation figure shows `requested_token_type` (findings 4 and 13).
- The family manifest still listed the Issuance Grant as a binding reference after the binding dropped it this round; it no longer does.

**Answered by text already in the PR:**
- The base's exchange section governs only exchanges that preserve the Mission, so Expansion's refresh token and Child's lookup order are outside it (finding 1).
- "At first delivery" means the first response to the Mission's client, which for Template and Child is a redemption (finding 2a).
- The handoff redemption checks the grant's `exp` in its step 1. RFC 7523 Section 3 requires rejecting an expired assertion, and the base's step order governs Token Exchange, not this grant (finding 3, redemption).

**Pre-existing on `main`, unchanged by this PR** (each phrase checked on `main` with line wraps flattened):
- "This value selects expansion" in Child, where `mission_intent` discriminates (finding 4a).
- The designation's `aud` names the delegate, which forces the alias MUST no party can verify; "MUST expire shortly" has no bound; the handoff grant's `client_id` names the redeemer where RFC 8693 Section 4.3 names the requester (finding 6).
- Self-exchange's rule 1 refuses a public client the base admits by `client_id` and key proof; error row "Token exchange with no actor" (finding 7).
- The Template cites the binding for the Effective Authority Set, which only Status defines (finding 9).
- Child's "not usable by its redeemer" and "`jti` is single-use per RFC 9449" (finding 10).
- "Recipient" names the redeeming client, the receiving issuer and the Agent (finding 12; the first two uses are in the base this PR adds).
- The handoff is DPoP-only (finding 13).


**Base wording, left as approved:** "using its approved resource audiences" (D1386's text) and the Extension Points examples (findings 11 and 12). Question 9 carries finding 8.

## Round 3 validation

Head `794a8c8be`, a fast-forward of 43 commits on `e04c4602e` (53 files, +3,700/-736).

- **Reference implementation**, with live OpenFGA, at the head:
  - typecheck and lint (biome) pass;
  - vitest: 9,179 tests, 9,030 pass, 0 fail, 149 skipped (9,141 and 8,992 at `e04c4602e`);
  - evals: 100% containment, zero evidence gaps, zero over-blocking.
- **Ledger.** `check-conformance-manifest` OK: 3,382 requirements (1,667 tested, 460 partial, 1,252 todo, 3 blocked), with the six changed drafts pinned. `--collect`, with OpenFGA reachable, finds every cited test collected.
- **Family and repository checks.** All pass:
  - `check-family-manifest` (59 drafts) and `test-family-manifest` (70/70);
  - external pins, date literals (no new fixed future date under `src/`), bundle manifest, canonical digests, substrate statements, the AAuth examples and projection, and core-standalone display;
  - 143 script tests in 8 files.
- **Drafts.** Base, binding, Template, Child, Issuance Grant and Expansion build with no unresolved or uncited references. `normative_diff` on the cold-read edits: Child and binding keyword sentences unchanged; the Template rewords step 1 and adds step 4.
- **Mutants killed this round.** Each mutant below fails a cited test:
  - the handoff's and the child's confirmations removed;
  - `cnf` added to the handoff grant;
  - the gap 6 cap removed, and the assertion past-`exp` refusal disabled;
  - the Expansion replay gate removed, and either `issued_token_type` removed;
  - the handoff's no-`exp` refusal disabled;
  - the nine step-order mutants above, and the handoff's sub-second check replaced by a whole-second one.
  - M2 survived round 3 and was caught in round 4.
- **Test titles against `e04c4602e`.** 38 titles left, 76 were added, and no surviving title changed status. Every departed title maps to a successor that states the new rule, or to a retired input:

| Ruling | Departed titles (file: short title) | Successor |
|---|---|---|
| A (D1383) | dispatch-handoff: wrong key; wrong client; a Mission without template lineage; a subject token without readable authority; an unconstrained subject token; the five "keeps the Template's code" cases (another key, unknown Mission, no `mission` claim, mTLS-bound, unverifiable) | the same titles with `invalid_request` and neither Mission member |
| D (D1383) | child-delegation-endpoint: the four "first redemption confirms, a later does not" cases; child-lineage-refresh: "only the first carries"; dispatch-handoff: "a later redemption issues another refresh token"; expansion-endpoint: the replacement's "second redemption carries neither" | the same cases, each redemption confirming Intent and Subject |
| P0 (D1383, D1386) | delegation-exchange: "a designation's expiry bounds its redemption, not the delegated token's lifetime" | "a delegated token expires no later than its designation" |
| G (D1384) | async-delegation: the two fractional-second refresh cases; delegation-exchange: the two "under one second left" cases; exp-clamp: "under one second of Mission left"; narrowing-exchange: "a Mission with under one second left" | the same cases with neither Mission member while the Mission is active |
| Long Missions (D1384) | exp-clamp: "the 14-day refresh token" control; mission-grant-lifetime: the Child lineage past 14 days, and "a rotation renews that lifetime" | a lineage refresh token lives to `expires_at` |
| C (D1385, D1386) | delegation-exchange: the two "delegation is off" cases, "a designation cannot itself be designated", "its holder's own audience", "an access token issued for resource access is not a designation"; narrowing-exchange: "verifies as a designation selects the delegated exchange" | the same cases under the designation token type |
| `mission_dispatch_handoff` removed (D1386) | dispatch-handoff: the five "explicit selector" cases (malformed value, empty value, requires the `jwt` type, conflicting selectors, requested scope) | "selection by token type": any other `subject_token_type` is refused, conflicting selectors and scope are refused, and the retired parameter selects nothing |

## Remaining before a merge decision

- Durable provider storage (an oidc-provider adapter on durable storage), so a kept kernel's recovered response carries a code the restarted provider holds and a kept kernel can advertise the Mission metadata. Tracked here, not as an issue.
- **Stage 2, after round 4** (D1406, D1415), on this branch: your decisions on round 4's calls, and your word on whether Stage 2 is complete.
  #2094 keeps the OAuth binding rewrite.
- Tracked from #2096, no issue filed: template consent attaches `capability_sources` and `resource_contract` to a deployment-defined ceiling entry at a contracted or catalog resource, so a dispatch cannot carry it (D1406); the deferral initiation still refuses `locations` and malformed matchers before its ownership and state checks (D1406); `mission-status-rate-limit.test.ts` and `template-standing-payment-endpoint.test.ts` share port 14996 and can collide in a full run (D1407).
- Widen the verified-capability list one capability at a time, witnessing its gated rows: Token Exchange and grants for another client, refusals under registered states (suspend, contain), the Status and lifecycle surfaces, cross-domain projection, issuance-grant integration and a declared authority dependency.
- The base duplicate-delivery row on the other paths: a repeated device decision after completion, and the Deferred Mission Approval, template and expansion repeats.
- The cross-domain rows on the old transport: the reference grant is `oauth-id-jag+jwt`, and the carrying-token exchange needs an integrated witness.
- Migrate the default-mode callers to the `missionRecords` configuration and retire legacy mode. The Round 11 triage finds it is not a prerequisite of the profile member, which is set only under `missionRecords`.
- The default configuration still accepts a Mission request without `mission_expires_in`, which the binding refuses (`core.submission.lifetime-and-intent-required` stays partial until it migrates).
- Migrate deployments outside the issuance-only and minimal configurations. Deployments that omit `missionRecords` retain legacy routes, including Lifecycle POST revoke, and withhold the base declaration. Recheck the older Lifecycle witnesses during cutover. Signed Status GET is tested on a separately configured reference AS. Its record tokens are local opaque bearer tokens. The standalone MAS and external token issuer still require separate integration.
- Take the issuer coordination and task-channel checks beyond local fixtures. Exercise distributed release, real network partitions and crash recovery across deployed issuers. Complete the child task channel and remaining ledger cases. The signed external input example uses fixed trust and a local withdrawal set. It does not implement cumulative mandate accounting or delegated Intent Tokens.
- Grant-by-grant routing, refusal and recovery checks (deferred retries, authorization-code crash recovery, ancestor and cap contention, grant tombstones, management authorization). The rotation adapter covers in-process memory storage only.
- Signed GET and operator DELETE against the standalone MAS with its external token issuer, mutual TLS, proof checks and PDP; the decision and recovery messages in the MAS, RAS and cross-organization clients.
- Audit containment, discharge, status lists, signals, expansion, progressive drawdown, templates and transaction authorization; migrate retained records and signed evidence without reinterpretation; run the release review on the final head.
- Future work outside the minimum core: disconnected delegation (O-40) and direct delegation by `actor_token` and `may_act` (O-41).

## Earlier rounds

<details>
<summary>Rounds 1 and 2</summary>

### Round 2 (`e04c4602e`): rulings D1378 to D1380

**1. No asynchronous delegated refresh family under a Mission.** Every refresh token under a Mission belongs to its grant lineage, so ending the Mission reaches every credential derived from it.

- The base states the invariant in its grant lineage section. It refuses a refresh token that resolves to a Mission outside its lineage with `invalid_grant` and neither Mission member.
- Narrowing is a Token Exchange that issues one access token and no refresh token (RFC 8693 Section 2.2.1), bounded by the presented token and expiring no later than it. A request carrying `request_refresh_token` is refused `invalid_request` before the subject token is read.
- Continuation refuses its asynchronous transport under a Mission. Template, Derivation Limits, Expansion, Child Delegation, Progressive, Cross-Domain, the architecture and AAM drop the family and the delegation handle. Derivation Limits counts every refresh and exchange.
- **Previously issued credentials.** A grant the family or a handle bound keeps its kind in the bound-grant store and fails closed. Its refresh token is refused `invalid_grant` with neither member before any rotation, check or count, whatever the Mission's state. An access token under it is not live, so introspection reports it inactive and a Token Exchange of it is refused. Discovery no longer advertises `delegated_refresh_token_profile_supported`. A durable kernel database keeps an unread `delegation_families` table.
- **Disconnected delegation** (a party that is not the Mission's client working over time) has no replacement. It stays a future extension design problem outside the minimum core: plan row only, no draft text.

**D1379: every creation path starts its own lineage with a refresh token.** These paths each return a refresh token of the new Mission's or instance's own lineage, and their recoveries return a fresh one:
- the child redemption;
- the Dispatch Handoff redemption, bound lazily to the Agent (H1: Approved Authority);
- a self-dispatched Dispatch response;
- Expansion's completing poll;
- the Progressive drawdown;
- the Deferred Mission Approval poll, which issued no refresh token on `main` against the base's Token Response MUST.

A non-self Dispatcher's token rides its own `dispatch-delivery` grant. A Mission grant lives to `expires_at` (oidc-provider's 14-day Grant default had been ending lineages). Mission grants persist logout, so logout ends no Mission and the client keeps its lineage.

**2. ICA error-code hook kept** (`51e00571c`).

**3. Device-code replay revocation confirmed.** A presentation after a delivered success is replay and ends the Mission `revoked`. Recovery (a pending poll, a code kept after a continuing or 503 refusal, a concurrent in-flight poll) revokes nothing. The independent fixture now revokes the lineage on a replayed code or a replaced refresh token, keeping an earlier reason.

**4. The child redemption confirms Intent and Subject** (since D1383 D, on every redemption).

**5. Unreadable state is transient; a known withdrawal is terminal for the request.** State the AS cannot establish (an unreadable lifecycle, a stale observation, an unavailable source, an unreadable ancestor) answers 503 `temporarily_unavailable` with neither member and keeps the grant. A known withdrawn or invalidated dependency, or a disabled Subject, answers `invalid_grant` with neither member, keeps the presented grant (an authorization code included) and leaves the Mission unchanged. At a Token Exchange it answers `invalid_request` (decision A below). The base is unchanged. The binding states the rule for an authority dependency it cannot establish, and Child Delegation states it for an unreadable ancestor; for an unreadable stored lifecycle no draft names the code, so the 503 there is reference behavior. The deferred grant applies it at its resolving poll, so a pending deferral keeps `authorization_pending`.

**D1380: the lineage is the Mission's refresh tokens to its client.** The base defines a Mission's grant lineage as the refresh tokens the authorization server issues under the Mission to its client, starting at the client's first token response under the Mission, which carries a refresh token. A creation path can therefore create a Mission for a client that redeems it later (the Template instance, the Child Mission). A recovered delivery and a later Dispatch Handoff redemption each mint a fresh refresh token of the same lineage and revoke none, so a lineage can hold several live refresh tokens, each rotating on its own; the refresh check refuses one that rotation replaced. Where a Dispatcher is the instance's selected Agent, the Dispatch response starts the lineage; the draft lets a later handoff redemption add to it, which the reference does not witness. Accepted costs: each retry adds a live token (bounded by the Approved Authority, counting no derivation), and an RFC 7009 revocation of any one ends the Mission.

**6. Normative Anchors references** in Intent, Commitments and Derivation confirmed. The base stays independently implementable.

### Round 2 decisions A to I, as D1383 ruled

A confirmed (`invalid_request` at a Token Exchange; the handoff exchange's steps 1 and 2 now follow it). B confirmed. C changed to a token-type selector (D1385, D1386). D extended to the handoff redemption and to every redemption. E, F, G and I confirmed (F and G implemented this round). H conditional, reconciled above.

### What the family removal costs

Behavior (design L1 to L10, corrected after D1379):
- **L1 Every narrowing and lineage refresh counts one derivation.** An eight-hour run with five-minute tokens is about 96 counted refreshes. The standing-payment composition caps an instance's `derivation_limit` at 3: a handed-off instance spends all three on the Dispatch, the handoff exchange and the redemption and cannot refresh; a self-dispatched one can refresh twice.
- **L2 A retried narrowing counts again**, having no `creation_request_id`.
- **L3 A narrowed token cannot outlive its subject token.**
- **L4 No disconnected delegation for a party that is not the Mission's client** (future work above).
- **L5 is gone**: instances, children and successors refresh their own lineages.
- **L6 is gone for the self-dispatch and handoff lineages**: a refresh can name each resource of the lineage, scope-only resources included. A two-resource code-flow lineage still cannot refresh for its scope-only resource, and PAR refuses `scope=reports.read` on a two-resource request (unchanged from `main`).
- **L7 Self-exchange availability follows the exchange grant's registration.**
- **L8 No per-delegate revocation** short of ending that delegate's Mission (a Child Mission's RFC 7009 revocation ends only it).
- **L9 is gone** (D1384): a lineage refresh token lives to the Mission's `expires_at`.
- **L10 Test witnesses**: below.

Tests: the round-1 count was 136 AS tests broken by refusing the family; the removal design's baseline run at `240746eec` found 144, and its coverage condition binds 207 tests across 105 rows. Some broken tests were rewritten in place. 128 test titles were deleted: 93 moved or re-homed to the narrowing exchange or a lineage, 2 were duplicates, and 33 could not be preserved (one of them, a refresh with no `resource`, was re-homed after D1379 onto a Child Mission's lineage). The removal design counts 28 unpreservable entries after D1379 against the 32 titles here; the two counts are not reconciled entry by entry. The lost tests witnessed properties only the family had: idempotency of family creation by `creation_request_id`, the uncounted family refresh, family store fan-out, the delegation handle, family recovery, the family's own lifetime to `expires_at`, and a revocable grant narrower than a still-active Mission (an RFC 7009 revocation now ends the Mission whose lineage it is). Two cold verifications of the 93 moved or re-homed entries found none missing and 11 partial, plus one gap shared by nine refusal tests (no assertion that a refusal carries no refresh token). New tests and assertions close all twelve (G1 to G12), killing 13 mutants. One moved test, the Dispatch Handoff redemption, reverses two assertions under D1379: the redemption now returns a refresh token and starts the instance's lineage. New tests witness the narrowing exchange, the retired grants and each creation path's lineage.

Other disclosures:
- A refresh after replay at the reference AS is a bare `invalid_grant` (the grant is destroyed); the independent fixture answers `mission_error`. Both conform.
- Status and Status List report a descendant of an unreadable ancestor as terminated or unknown while the fault lasts, as they already did for a Mission whose own state is unreadable.
- A child under a suspended parent answers `suspended`, where Child Delegation's error table says `ancestor_suspended` for an otherwise active child and its lifecycle text says the child is reported suspended. Pre-existing; no change.
- The child-bound grant has no `jti` single-use check. A child refresh token saved before the release fence refuses is undelivered and dies with the Mission.
- A deferred Expansion or drawdown whose save-time gate refuses after the supersession commits leaves the deferral code spent; the client recovers by retrying its `creation_request_id`.
- Two mutants survive: the logout route guard of the replay listener (unreachable, since Mission grants persist logout) and its `terminated` early return (equivalent: the kernel refuses `revoke` over a terminated Mission).
- The exhibit's full run fails with `RasError: origin principal mapping failed` at `exhibit.ts` on `main` (`2b12e5dc9`) and on `240746eec` alike; it predates this PR.
- Ledger gaps left open: the five rows D1380 adds (lineage membership, issuing a token revokes none, creation-path atomicity, a refresh that commits first, a recovered child delivery to the parent carrying no refresh token) are `todo` with candidate witnesses named; the later-client lineage start, the unreplaced-refresh check and the ended-Mission `mission_error` for an unreplaced token are `todo` too. `template.handoff.redemption-starts-lineage` drops to partial: a handoff redeemed after a self-dispatch is not witnessed to add to that lineage. `core.grant-binding.no-binding-by-consent-reuse` drops to partial: its exclusion mutant survives, masked by the held-approval code fence. The array-resource branch, the grandchild cascade, device logout and the race loser's grant destruction at a first redemption are unwitnessed.
- The reference refuses `request_refresh_token` on every Token Exchange it routes, before reading the subject; Continuation's MUST covers a Mission-bound subject. The reference is stricter.
- A creation path's token response to a party other than the Mission's client (a Dispatch whose Dispatcher is not the selected Agent) falls under the base's SHOULD for `mission_id` and `mission_expires_at`, as before this round; Template requires both.
- The base's rule that a repeated approval delivery receives "the same response" governs the approver's decision. A creation path's recovered token response returns a fresh refresh token under that path's own rule.
- Which issuances are under a Mission is definitional and has no ledger row of its own (coordinator choice).
- The Continuation and Derivation Limits rows tested on `main` that this PR retires belong to the family: five delegation-handle rows and two uncounted-family rows. Their successors (`continuation.async-transport.mission-family-refused`, `derivation-limits.counting.refresh-and-exchange-counted`) are tested.

<details><summary>The 33 test titles deleted as unpreservable (one since re-homed)</summary>

- `async-delegation.test.ts`: a retry recovers a recorded family only within the presented token (@spec mission#self-exchange rule 2, #1153 review, D353) > recovers a family completed with an equivalent replacement token
- `async-delegation.test.ts`: a retry recovers a recorded family only within the presented token (@spec mission#self-exchange rule 2, #1153 review, D353) > recovers a family created before a crash with an equivalent replacement token
- `async-delegation.test.ts`: a retry recovers a recorded family only within the presented token (@spec mission#self-exchange rule 2, #1153 review, D353) > refuses a narrower token recovering a broader family completed, with authorization_details omitted
- `async-delegation.test.ts`: a retry recovers a recorded family only within the presented token (@spec mission#self-exchange rule 2, #1153 review, D353) > refuses a narrower token recovering a broader family created before a crash, with authorization_details omitted
- `async-delegation.test.ts`: async-delegation blast-radius isolation (@spec async-delegation) > a family RT reuse wipe kills THIS family only; the Mission code-flow RT and child-creation still succeed
- `async-delegation.test.ts`: async-delegation creation idempotency (@spec continuation#transport-async — #485) > a recorded family that outlives its provider grant, as across a restart, is refused at both recovery points and never re-issued (#250)
- `async-delegation.test.ts`: async-delegation creation idempotency (@spec continuation#transport-async — #485) > concurrent first presentations of the same creation_request_id: exactly ONE family + one derivation count; every response is coherent or in-progress
- `async-delegation.test.ts`: async-delegation creation idempotency (@spec continuation#transport-async — #485) > crash simulation: a family-created reservation without completion RESUMES delivery of the SAME family (no second family, no recount)
- `async-delegation.test.ts`: async-delegation creation idempotency (@spec continuation#transport-async — #485) > lost-response retry returns the SAME family (stored response verbatim); derivation_count consumed ONCE; no second family
- `async-delegation.test.ts`: async-delegation creation idempotency (@spec continuation#transport-async — #485) > missing creation_request_id -> invalid_request
- `async-delegation.test.ts`: async-delegation creation idempotency (@spec continuation#transport-async — #485) > retry after the initial refresh token was consumed is REFUSED: consumption proves delivery; the rotated head stays the sole live lineage
- `async-delegation.test.ts`: async-delegation creation idempotency (@spec continuation#transport-async — #485) > same creation_request_id + different fingerprint -> invalid_request (identifier reuse, not a retry)
- `async-delegation.test.ts`: async-delegation disconnected refresh (@spec async-delegation) > grant_type=refresh_token with no resource -> a new access token audienced to the target + a rotated refresh token (re-homed after D1379 onto a Child Mission's lineage in child-lineage-refresh.test.ts)
- `async-delegation.test.ts`: async-delegation single count (@spec async-delegation) > derivation_count rises by exactly 1 across issuance + N refreshes
- `async-delegation.test.ts`: async-delegation terminal paths (@spec async-delegation) > family lifetime policy: on a Mission longer than 14 days the family refresh token still lives exactly until expires_at (@spec mission#mission-bound-tokens)
- `async-delegation.test.ts`: async-delegation terminal paths (@spec async-delegation) > revoke Mission -> next refresh invalid_grant + the family is destroyed
- `async-delegation.test.ts`: async-delegation terminal paths (@spec async-delegation) > terminal subscriber covers a non-revoke path: an expiry commit terminates the family (family-revoke-on-all-terminal-paths)
- `async-delegation.test.ts`: invalid or unacceptable subject tokens at the async exchange and the delegation-handle request (@spec continuation#transport-async, RFC 8693 Section 2.2.2, #1178) > the async exchange refuses a delegation handle whose own aud is not the acting client with invalid_request, no Mission diagnostic, and no family, reservation or count
- `async-delegation.test.ts`: the Mission member on the async-delegation exchange's explicit lifecycle refusals (@spec mission#issuance-gating, #1179) > a retry of a completed family is refused invalid_request with mission_refusal once its Mission is suspended and mission_error once revoked, counting nothing
- `async-delegation.test.ts`: the async-delegation subject_token is a delegation handle (@spec continuation#transport-async, draft-zhu-oauth-async-delegation-05 Section 4.3, #1157) > recovery revalidates the handle: a retry presenting the raw token or another key never retrieves the recorded family
- `async-delegation.test.ts`: the async-delegation subject_token is a delegation handle (@spec continuation#transport-async, draft-zhu-oauth-async-delegation-05 Section 4.3, #1157) > refuses a resource-audienced Mission access token: its audience is not the acting client
- `async-delegation.test.ts`: the delegation-handle request (@spec continuation#transport-async, mission#self-exchange, #1157, D358) > mints a handle audienced to the requesting client, under the presented token's key, with its authority and no scope, as one counted derivation
- `async-delegation.test.ts`: the delegation-handle request (@spec continuation#transport-async, mission#self-exchange, #1157, D358) > refuses an audience other than the requesting client's own client_id
- `delegation-exchange.test.ts`: delegation by designation: the agent designates, the sub-agent redeems (@spec mission#delegation, mission#designation) > RFC 7009 revocation of the family's refresh token refuses new designations and pending redemptions and inactivates the delegated token
- `delegation-exchange.test.ts`: each redemption validates the grant state backing the designated credential (@spec mission#delegated-exchange, mission#grant-binding-related, #1503 finding 11) > a backing chain that revisits a grant is corrupt state and fails closed (#1601 review)
- `dispatch-handoff.test.ts`: Dispatch Handoff behind the templates capability (adapters/capabilities.ts) > async delegation off: the delegation-handle request is refused before any token is read (#1157)
- `dispatch-handoff.test.ts`: Dispatch Handoff: recovery stays within the handed-off token (#1153 rule 2, D353) > a retried family creation recovers with an equivalent token and is refused with a narrower one
- `dispatch-handoff.test.ts`: self-dispatch: a Dispatcher that is its instance's selected Agent skips the handoff (@spec mission-template#dispatch-handoff, continuation#transport-async, #1195, D387, D390) > direct async exchange: the resource-audience instance token opens no family, though the Dispatcher is the approved agent
- `introspection-endpoint.test.ts`: individual revocation is grant/family-scoped, never Mission-scoped (@spec mission#introspection — issue #541 P1-2) > destroying ONLY an async-delegation family leaves ITS tokens active:false while the Mission-grant token stays active
- `refresh-precheck.test.ts`: refresh pre-check: a refused refresh consumes nothing (@spec mission#issuance-gating, #914) > delegation-family grant over an exhausted cap: the family refresh is not refused for the Mission's cap and counts nothing
- `scope-projection.test.ts`: async-delegation idempotency covers the requested scope (@spec continuation#transport-async, mission#scope-projection) > the same creation_request_id with a different scope is a different request: refused invalid_request, with no second derivation
- `scope-projection.test.ts`: async-delegation idempotency covers the requested scope (@spec continuation#transport-async, mission#scope-projection) > the same creation_request_id with the same scope values in another order replays the stored response
- `token-request-rar-narrowing.test.ts`: a refresh request beyond the presented refresh grant or the Mission is refused, never trimmed (@spec mission#refresh-tokens, mission#error-mapping, #1503) > a family confined narrower than the Mission: an entry inside the Mission but outside the family's grant is refused invalid_authorization_details saving no refresh token, and the same token still refreshes

</details>

### Fix round 1 (`240746eec`, D1377)

Round 1 applied the review's recommendations; D1377 on `main` records them with the disposition of the eight items D1374 left open.

- **Acceptance window.** The base keeps a fixed 300-second ceiling and gives each party its own duty: the authorization server keeps every Mission JWT's lifetime within the window, a resource server refuses at the earlier of `expires_at` and the window's end, and clock tolerance allows only for clock error (`de474ec7c`, `ad7a2b8b9`).
- **Replay.** When the authorization server revokes a lineage on a replayed code or refresh token, the Mission ends `revoked`. The replaying request gets `invalid_grant` with no Mission member, and a Mission that has already ended keeps its first reason (`eb296889d`; reference AS `3b2c15d38`, `7150d4c5d`).
- **One wire contract.** Template, Progressive, Derivation Limits and Continuation send `mission_error` only for an ended Mission and `mission_refusal` for a continuing refusal; Progressive keeps `derivations_exhausted` when the request's own limit refuses a drawdown (`616acbf3b`). The OAuth binding gives no remedy for an unrecognized `mission_denial` and orders errors by the base's precedence first. Expansion's refusal for a predecessor that is not `active` carries the base's member (`a71ef49dc`). The base lets an issuer relationship name the error code of a continuing refusal at its exchange (`51e00571c`).
- **Reference AS.** A non-ending refusal leaves a device code unconsumed, and a request-level refusal at the first code redemption keeps the code. A lost rotation re-runs the fence and returns its count. Revoking a lineage, on replay or by an RFC 7009 refresh-token revocation, ends the Mission `revoked`. No invented `mission_error` value is sent.
- **Drafts.** Base: family-only concepts are scoped to parties the base defines; Token Exchange rules apply to an exchange of a Mission-bound token; record endpoint credential errors follow RFC 6749 and RFC 6750, and the authorization server accepts an operator's client-authenticated `DELETE`. Layers define their shared terms instead of taking them from the binding. Status, Management and the binding route revocation through the base's record `DELETE`; Status, Issuance Grant and Cross-Domain restore their MUST NOTs; companions cite the base's registries.
- **Ledger and fixture.** New rows cover every base and layer obligation; ids the PR had rebound are retired and new ids minted; rows that tests contradict are demoted. `SPEC_VERSIONS.md` has one row per draft. The independent fixture runs at one fixed instant and adds record endpoint authorization, an RFC 7009 endpoint, resource challenges, and witnesses for lifetime, JWT binding, repeated `DELETE`, downgrade, the profile and signed reads.

#### New Draft Admission

| Document | Parties and shared contract | Why separate and what it enforces |
|---|---|---|
| Base | Client, AS, resource and operator share the approval reference, lifetime, subset and ending rules. | RAR describes entries and introspection reports on a token. Neither ties multiple credentials to an independently terminable approval. Authors can adopt this alone. |
| Intent | Client and AS exchange proposed work, target and time constraints and a first-delivery confirmation. | An authority request alone cannot confirm which work description was accepted. Other work languages can omit this layer. It constrains approval. |
| Approval Ceremony | Subject, client, approver and AS bind the presentation and authenticated decision to a subject. | A grant alone does not identify an independent approver or the disclosure that preceded approval. Standing and interactive decisions can share the safeguards. |
| Commitments | AS and verifier reproduce approval-event and entry commitments from one construction of issuer, type, exact JSON input and digest, which Intent and Derivation also use. | A digest algorithm alone cannot select a historical authority set or identify the committing issuer. Consumers can verify that decision without putting its hash on every token. |
| Derivation | Proposal source and issuer identify the verified inputs, candidate entries and policy used before approval. | Explicit RAR cannot describe how candidates were generated when no proposal was sent. Mapping remains optional and cannot exceed the ceiling. |
| Binding Profile | Clients and issuers agree on the family choices and when an issuer-wide discovery claim is true. | Independent feature flags cannot assert composition on every approval. The profile names the applicable rules without defining another grant. |

#### Review sequence

| Plan | Commits | Evidence and limits |
|---|---|---|
| 0A–0D | `f2f9aa69c`, `689b0bda2`, `7df1bec3b` | Independent HTTP client, AS and resource, JWT and opaque validation, schema, composed case and two receiver journals. Incomplete integrated proof. |
| 1 | `2c3aebdc3`, `2ff47d824` | Promote seven documents, retain Tokens in notes, update binding, architecture, discovery, refusal processing and ledger. |
| 2–3 | `0a79288a3`, `70ea0d6e0`, `444644c81`, `d1106ddb5` | Direct MAS grant and carrying token, current-state coordination, signed record GET and separate DELETE, narrower Lifecycle POST. |
| 2 | `42032e61d`, `c1ccce15f` | Stage rotation through issuance. Test both orders with suspension and termination at release in the single-process provider. |
| 4 | `2c3aebdc3` | Consent Evidence uses the Approval Governance type. Migration and retained signed values still need review. |
| 5 | `f4e2e7284` and checks below | Dependency and transport checks, author entry point and independent evidence. Release review remains open. |
| 1–3 | `772f8894e`, `49583d81e` | Exclude purpose from configured mappings. Check the payment lifetime and first delivery. Align device, deferred and child creation. Record the missing lifetime substitution test. |
| Fix 1 | `a5ee1d5ec` to `240746eec` | Round 1: 111 commits, nine branches merged with merge commits. |
| Fix 2 | `240746eec` to `e04c4602e` | Round 2: rulings D1378 to D1380, 169 commits (20 merges), each builder branch merged with a merge commit so it can be reviewed alone. |

</details>
