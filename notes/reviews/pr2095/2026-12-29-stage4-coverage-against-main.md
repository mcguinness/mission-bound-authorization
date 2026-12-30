# Stage 4: coverage against `main`, requirement by requirement

Slice 0 of Stage 4 (D1494, D1495). The owner's boundary: "Restore coverage
against `main` requirement by requirement. Aggregate test counts alone are
insufficient." This record lists every row `tested` on `main` that is not
`tested` on #2095, with its disposition and owning slice. Each slice updates
its rows here as it lands.

Compared: `origin/main` against #2095 at `9984fabdf`. Main has 3,088 rows and
the branch 3,504. 56 rows tested on `main` are not tested here: 28 have no row
with that id, 27 are partial and 1 is todo. Each row's draft text was read at
its anchor on both refs, and main's cited tests were looked up on the branch.

## Result

- **Retired, 26.** The branch draft no longer states the requirement (a
  ruled text change). Each has a successor row or is owned below.
- **Renamed, 2.** The same obligation under another id.
- **Regressed, 28.** Same id, lower coverage.
- **Missing, 0.** No obligation that `main` tested is still stated on the
  branch without a row. Every surviving `main` witness is either already cited
  by a branch row or tests a path the branch no longer governs, so none can be
  relabelled.

Owners name a Stage 4 slice adopted in D1494, except W6 (Status's release
check), which is call 14, still open until its slice.

## Retired and renamed (28)

| Row on `main` | Class | Successor on #2095 (coverage) | Owner |
|---|---|---|---|
| status.read.mission-status-scope | renamed | `mission:read` (status:303); `status.auth.signed-read-scope` (partial) | W6 (call 14) |
| status.lifecycle.revocation-means-client-auth | renamed | base DELETE; `base.management.operator-delete` (tested); mTLS twin `status.lifecycle.operator-delete-mtls` (todo, deferred D1494) | none |
| status.read.unparseable-body-refused | retired (GET, no body) | `status.request.signed-read-malformed-refused` (tested) | none |
| status.read.repeated-auth-parameter | retired | `status.auth.duplicate-auth-fields-refused` (partial) | W6 (call 14) |
| status.read.repeated-parameter-malformed | retired (form to headers) | `status.request.signed-read-malformed-refused` (tested) | none |
| status.request.form-post | retired (D1377) | `status.request.signed-read-get` (partial) | W6 (call 14) |
| status.request.nonce-syntax | retired | `status.request.mission-nonce-syntax` (tested) | none |
| status.request.private-key-jwt-params | retired | `status.auth.client-authentication-not-read-credential` (partial) | W6 (call 14) |
| status.metadata.status-endpoint | retired | `status.metadata.status-supported` (todo) | W6 (call 14) |
| status.metadata.status-auth-methods | retired | `status.auth.client-authentication-not-read-credential` (partial) | W6 (call 14) |
| status.metadata.status-auth-methods-no-shared-secret | retired | same | W6 (call 14) |
| status.metadata.status-assertion-algs | retired | same | W6 (call 14) |
| status.conformance.revoke-only-class | retired (Lifecycle `revoke` removed) | `status.lifecycle.revoke-operation-refused` (tested); `base.management.operator-delete` (tested) | none |
| status.lifecycle.mission-error-diagnostic | retired (`suspended` answers `mission_refused`) | `status.lifecycle.suspension-refusal-signal`, `completion-terminal-signal` (partial, D1466) | W6 (call 14) |
| derivation-limits.counting.async-family-refreshes-uncounted | retired (D1378) | `derivation-limits.counting.refresh-and-exchange-counted` (tested) | none |
| derivation-limits.rendering.async-family-disclosure | retired (D1378) | none needed | none |
| core.designation.expiry-bounds-redemption | retired (reversed, D1386) | `core.designation.delegated-token-expiry` (tested) | none |
| issuance-grant.effective-set-projection.refresh | retired (D1378, no refresh) | `issuance-grant.refresh.no-renewal-authority` (partial); `effective-set-projection.redemption` (todo, todo on `main` too) | W4-4 |
| issuance-grant.effective-set-projection.refresh-token-not-consumed | retired (D1378) | `issuance-grant.transient-failure.grant-preserved` (todo) | W4-4 |
| template.handoff.delegation-handle | retired (D1378) | `template.handoff.redemption-audience` (tested) | none |
| template.handoff.agent-continues | retired | `template.handoff.agent-approved-agent` (tested) | none |
| template.handoff.empty-selector-omitted | retired (D1386 replaced `mission_dispatch_handoff` with a token type, template:2032) | `template.handoff.token-type-selects`, `selector-refusal` (tested) | none |
| template.handoff.self-dispatch-exchange | retired | `template.handoff.self-dispatch-narrowing` (tested) | none |
| continuation.async-transport.handle-audience | retired (D1378) | `continuation.async-transport.mission-family-refused` (tested) | none |
| continuation.async-transport.handle-possession | retired | same | none |
| continuation.async-transport.handle-request | retired | same | none |
| continuation.async-transport.handle-key-and-authority | retired | same | none |
| continuation.async-transport.self-dispatch-handle | retired | same | none |

## Regressed (28)

| Row | Reason on #2095 | Owner |
|---|---|---|
| 20 `cross-domain.*` rows (below) | The old transport exercises a constituent check; the carrying token needs an integrated witness (D1376, D1422). Six have changed text. | W4-2 (replay concurrency and late redemption with W4-3) |
| issuance-grant.effective-set-projection.mission-bound-fails-closed (todo) | Direct MAS redemption does not exist (D1378) | W4-4 |
| device-authorization.discovery.explicit-support-before-sending (client) | A reference gap, not only a witness: the demo device client checks `mission_bound_authorization_supported` (`src/demo/src/device-mission-client.ts:98`), where the draft requires `mission_binding_profile_supported` (device:186-191) | W3-4 |
| core.issuance-gating.reversible-state-not-termination | Sentence replaced (core:2826-2827); witnesses cover a subset, per-grant codes unchecked | W3-3 |
| core.issuance-gating.profile-code-override | Sentence replaced (core:2828-2830); same | W3-3 |
| core.grant-binding.no-binding-by-consent-reuse | The exclusion mutant survives, masked by the held-approval code fence | W3-3 |
| core.introspection.composite-active | The accepted deviation for an unreadable termination (D1490); #2100 | Stage 3 residue, no Stage 4 slice |
| status.idempotency.reason-aware-conflict | `suspend` against a terminated Mission is not asserted (D1466) | W6 (call 14) |
| status.auth.client-no-shared-secret (client) | Only the selected method is checked (D1466) | W6 (call 14) |

The Cross-Domain rows: `resource-as.local-policy-bound`,
`cross-domain-grant.names-destination-client`,
`cross-domain-grant.mission-claim-carries-expiry`,
`cross-domain-grant.destination-client-unresolved-invalid-target`,
`cross-domain-grant.sender-constrained`, `resource-as.rejects-replayed-grant`,
`resource-as.authenticates-redeeming-client`,
`resource-as.client-id-identifies-redeemer`,
`resource-as.grant-client-id-matches-authenticated-client`,
`dual-axis.entitlement-consulted`, `resource-as.local-token-exp-bounded-by-grant`,
`resource-as.refuses-missing-malformed-or-elapsed-expiry`,
`resource-as.local-token-preserves-expiry`, `conveyed-delegation.provenance-rule`,
`conveyed-delegation.current-hop-unchanged`, `conveyed-delegation.record-unchanged`,
`conveyed-delegation.nested-members-omitted`,
`resource-as.local-token-sender-constrained`, `resource-as.local-token-not-bearer`,
`revocation.late-redemption-bounded-by-grant` (each prefixed `cross-domain.`).

## Notes

- `template.handoff.empty-selector-omitted`: the Stage 4 plan listed it as
  absent with no disposition. D1386 removed the parameter; the replacement is
  tested. Settled.
- Recorded until now only in ledger notes: the two Derivation Limits rows,
  `core.designation.expiry-bounds-redemption` and three Template rows. This
  record is now their disposition.
- Orphan `@spec issuance-grant#effective-set-projection` tags remain in
  `async-delegation.test.ts:1216`, `:1267` and `effective-set-projection.test.ts:69`
  (the Mission Issuer's own refresh, cited by no Issuance Grant row). W4-4
  re-homes or removes them.
- Not verified: that each already-cited ("present") witness asserts the
  revised text; each owning slice checks its rows' witnesses when it lands.
