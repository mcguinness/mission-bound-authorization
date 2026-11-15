# Two standalone recorded-entry contracts

These test artifacts use the existing real schema/CEL/model decision path, with
no domain Go callbacks or active-validator replacement. Inputs are entries,
not proposal envelopes, full Mission records or authenticated approval evidence.
Test bundle pins select fixtures only; they authenticate nothing.

## Source boundary

Inspected directly through Git at `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`:

- `src/packages/mission-core/src/authority-subset.ts:57-98`, `isAuthorityEntry`:
  nonempty resource/actions, optional constraints, closed amount/currency shape,
  uppercase currency and valid amount text. Later delegation/binding checks are
  explicitly deferred here, not silently treated as supported controls.
- `src/packages/mission-core/src/decimal-amount.ts:24-34`, `isValidAmount`, and
  `test/decimal-amount.test.ts`: unsigned decimal strings, zero, large integers,
  no exponent or special values; at most 18 fractional digits. No arithmetic or
  subset comparison is implemented by this artifact.
- `src/packages/mission-core/test/authority-subset.test.ts`, supported-input
  refusals and recorded child-policy cases: broader than this entry subset.
- `src/services/authorization-server/src/kernel/intent.ts:589-634` and
  `test/amount-bearing-admission.test.ts:75-133`: proposal shape, catalog claims
  and target containment are separate from the standalone entry predicate.
  See ../proposals/README.md for the published-schema/hand-validator discrepancy.

- `src/packages/mission-core/src/authority-subset.ts:60-75`: the bounded vendor
  rule is an optional nonempty array of nonempty strings. No uniqueness,
  trimming, case folding, catalog membership or URI rule is added. Frozen
  `test/authority-subset.test.ts:42-58` concerns vendor narrowing, not extra
  standalone-entry restrictions. These line boundaries are owner-supplied;
  fresh Git inspection was blocked in this slice, not retried.
- `src/services/authorization-server/src/kernel/authorization-details-metadata.ts:220-223`
  permits broader proposal vendor arrays. Our proposal artifact still excludes
  vendors; this slice makes no proposal coverage or parity claim.

## Acceptance table

| Fact | Proposal artifact | Recorded-entry artifact |
|---|---|---|
| Wire input | proposal wrapper, payment targets | entry itself |
| Payment amount `NaN`, signed/exponent/empty text | string shape accepted | semantic denial |
| Payment zero, leading zeros, large integers, 18 decimal places | accepted | accepted unchanged |
| Currency `usd` or wrong length | string shape accepted | semantic denial |
| Currency `ZZZ` | accepted | accepted; no registry lookup |
| Empty resource/action | proposal shape can accept | schema error |
| Capped catalog-declared invoice.list | denied | entry content valid; no catalog check |
| Undeclared action | accepted | accepted; no execution permission follows |
| Missing/empty constraints | accepted | accepted |
| Null/malformed cap, extra amount member | schema error | schema error |
| Payment delegation/capability_sources | opaque in this proposal subset | explicitly refused |
| Payment vendors missing | outside subset | accepted, with or without max_amount |
| Nonempty vendors array of nonempty strings | outside subset | accepted; order, duplicates, case, whitespace and Unicode preserved |
| Vendors empty/null/scalar or empty/nonstring items | outside subset | schema error |
| Valid vendors plus NaN cap / malformed cap | outside subset | CEL denial / schema error respectively |
| Other payment constraints, including requires_action_approval and terminal_when | outside subset | explicitly refused |
| Code-review revision empty / approve without tests | denied | denied |
| Code-review schema and other semantics | illustrative rules | same rules, no artificial tightening |

Code review is not a reference vocabulary. Declared checks do not prove they ran;
`approve` names an operation, not authenticated Mission approval. Ordinary entry
extensions remain opaque, ordered and committed, not additional enforced policy.
Unused fractional numeric extensions still refuse at CEL conversion in both
models. No extension is dropped or coerced to obtain acceptance.

CEL whole-string regexes reject final newlines, like existing Go validation.
The inspected JavaScript regexes use `$`, which can match before a final line
terminator; this stricter refusal is intentional, not executed TS parity.
Go tests cover deterministic original/JCS parsing, independent goldens and lifecycle
contrasts; reparsing the immutable input does not observe adapter internals. TS was not executed.
Content validity alone proves neither resource containment, issuance legitimacy,
proposal-to-grant narrowing, complete record validity nor runtime authorization.
