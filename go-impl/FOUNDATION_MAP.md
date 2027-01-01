# Frozen foundation map: C01–C11

Inspection only, not executed TS tests, implemented Go capability or a conformance claim. Except in the reconciled evidence section, references mean commit `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`, never current checkout source. Donor regressions supplement the frozen reference.

## Exact source/test paths

- S = `src/packages/mission-core/src/strict-json.ts` (`parseStrictJson`, decoded duplicate-name detection and complete-input check).
- J = `src/packages/mission-core/src/canonicalize.ts` (`canonicalize`, UTF-16 ordering and binary64 serialization).
- A = `src/packages/mission-core/src/anchors.ts` (`computeAnchor`, `verifyAnchor`, intent/authority/proposal helpers and typ constants).
- AT = `src/packages/mission-core/test/anchors.test.ts` (JCS bytes, vectors, prefix refusal, duplicates and trailing input).
- I = `src/services/authorization-server/src/kernel/intent.ts` (`validateMissionIntent`, private object validator, language/URI helpers; submission/evidence are separate functions).
- T = `src/services/authorization-server/src/kernel/types.ts` (MissionIntent lines 13–33, states lines 85–113, MissionRecord from line 384 and referenced provenance types).
- K = `src/services/authorization-server/src/kernel/kernel.ts` (approval, `insertRecord` line 774, `get` line 991 and derivation/expiry gates).
- KT = `src/services/authorization-server/test/kernel.test.ts` (semantic intake, creation/provenance, time ceilings and lifecycle assertions).
- ST = `src/services/authorization-server/test/submission-envelope.test.ts` (external envelope/evidence carriage, not bare semantic Intent).
- AS = `src/services/authorization-server/src/kernel/authority-source.ts`; AST = `src/services/authorization-server/test/authority-source.test.ts` (source establishment/refusal and provenance).
- AE = `src/packages/mission-core/src/authority-entry.ts`; AB = `src/packages/mission-core/src/capability-binding.ts`; AV = `src/packages/mission-core/src/authority-subset.ts`; AM = `src/services/authorization-server/src/kernel/authorization-details-metadata.ts` (typed entry, binding, actual validator and advertised proposal shape).
- D = `draft-mcguinness-oauth-mission.md` (named sections: Integrity Anchors, Canonicalization Rules, Mission Intent, Mission Record, Approval Event, Approval Basis, Authority Sources, Derivation Issuance Policy and Test Vectors; I-JSON requirements lines 2355–2375).

Read any alias with `git show 0788b4dc:<exact-path>`. Numbers aid navigation, not substitutes for inspecting the complete relevant function and tests before implementation.

## Capability-to-assertion schedule

| Patch / dependency | Frozen behavior / test evidence | New Go acceptance and explicit limitation |
|---|---|---|
| C01 / C00 | S; AT `parseStrictJson` tests: duplicate names, nested duplicates, ordinary JSON, trailing input; D I-JSON before JCS | Complete-input, decoded duplicate, Unicode/noncharacter and finite binary64 refusal tests plus valid boundaries. TS S delegates string decoding to JSON.parse and numbers to Number: stricter malformed-input refusal is intentional, not malformed-input parity. |
| C02 / C01 | J; AT `canonicalize (JCS)` byte fixtures and array-order test | Same canonical bytes for accepted JSON, UTF-16 key ordering, array/string preservation, negative zero/rounding boundaries. Typed Go containers, raw JSON and custom marshalers need new adapter tests; no corresponding arbitrary-Go-object TS contract. |
| C03 / C02 | A; AT `vector 1 intent_hash`, `verifyAnchor round-trips and rejects unknown algorithm prefixes`; D Integrity Anchors | Complete envelope byte/hash fixture and compute/verify tests; issuer/type/value changes must fail against expected hash. Prefix refusal belongs here, not deferred to C04. Hash validity is not approval. |
| C04 / C03 | AT vector 1 authority_hash, vector 3 intent_hash, Authority Set entry vector and reordered-entry assertion | Remaining exact byte/hash vectors mapped to names, deterministic sampled order/tamper invariants with fatal unexpected errors. No TS sampled property suite identified here; new properties supplement, never replace fixed vectors. Additional typ consumers stay in later inventoried profiles. |
| C05 / C04 | T MissionIntent; I lines 450–552, `isAbsoluteUri`; KT `rejects missing required members and bad expires_at`, past-expiry tests lines 510/522 | Required members, bounded semantic wire decode and programmatic checks below, then commitment roundtrip. No accepted unsupported optional or unknown field. External Submission envelope is deferred, not redefined as bare Intent. |
| C06 / C05 | I lines 527–535 and T task context members; KT MissionIntent validation group | Preserve absent versus present purpose/task_bounds/success_criteria through JSON and anchors; refuse null/wrong types/overbound arrays. Exhaustive presence/null/empty-array assertions are Go additions; not established by the narrow TS tests inspected. |
| C07 / C06 | I lines 537–548; KT `rejects requested_derivation_limit below 1`; AT vector 3 | Accept only finite integral binary64 >=1 with exact optional preservation. Add overflow/fraction/zero/null and expanded-serialization size cases. Effective AS policy clamp is later approval behavior, not this client request. |
| C08 / C07 | I language ABNF helper and lines 497–504; KT language test lines 71–119 and malformed Submission language test line 121 | Full syntactic BCP47 forms, duplicate variant/singleton refusal, case preservation, Unicode adversaries and changed commitment. No registry lookup or claim prose matches declared language. |
| C09 / C08 | T record/state/provenance types; K insert/get; KT active creation line 392, direct basis line 546, frozen-context transitions line 599, expiry-clock line 790 | Explicitly untrusted direct/core DTO, flat JSON/null/presence/time fixtures and active/freshness predicates including equality. No transitions, IDs, authenticated approval, public accepted snapshot or complete-profile codec. |
| C10a / C09, C05–C08 | I semantic member rules; existing Go C05–C08 refusal, presence and anchor tests | Replace Intent map-based schema checks with typed JSON decoding and named-field semantics; null must not become omission/empty prose, all accepted content/commitments unchanged. Comments explain the boundary. |
| C10b / C10a | T direct/core record; AE/AB/AV authority inventory; AM schema and proposal validator; AS/AST provenance shapes | Typed untrusted wire boundary: required/nullable/optional presence, one advertised RAR type, typed constraints/delegation/bindings and lossless declared extensions. No accepted record API or consistency claim yet. |
| C10c-1 / C10b | T; K insertRecord expiry invariant lines 792–822; KT refusal tests lines 466/486, effective expiry line 404 and direct basis line 546; AS/AST provenance rules; derive.ts resolveDerivationLimit | PRIVATE record consistency: historical Intent/time, provenance links, source-policy presence, identifiers, numeric ceilings, proposal/hash co-presence and anchor equality. New Go self-contained checks, not a TS hydration-parity claim; no authority-semantic or acceptance claim. |
| C10c-2 / C10c-1 | AE/AV supported authority rules; AM proposal validation; AB binding contents; inventory differing extension rules before work | Validate supported authority semantics and compose with C10c-1 before exposing acceptance. Source/catalog trust, narrowing/enforcement and atomic DB creation remain later runtime gates. |
| C11 / C10c-1 AND C10c-2 | K insert/get persisted JSON reconstruction; KT direct-basis store roundtrip line 546 and frozen-context line 599 | Only after BOTH gates expose owned validated snapshots/JSON APIs, detached views/buffers, zero-value refusal and atomic replacement. These Go ownership tests are new; TS store roundtrip alone does not prove alias isolation. |

## Authority admission evidence

C10b and C10c describe the typed implementation at
`ea9fc9f8f210c32d689aa48dc64bc009258b33f3`. Preserve its regression cases.
C10d separates artifact selection and validation from record consistency.

| Boundary | Inputs and evidence |
|---|---|
| Strict content and schema | S/J preserve original and canonical bytes. The offline jsonschema/v6 v6.0.3 adapter accepts local references and bundled metaschemas. Validate numbers exactly without coercion or defaults. |
| Proposal | Compare AM with [payment and illustrative review fixtures](kernel/testdata/proposals/README.md). A submitted proposal has its own role contract. |
| Recorded grant | Check AV, AB, decimal amounts and [grant fixtures](kernel/testdata/grants/README.md). AV:60-75 constrains vendor arrays differently from AM:220-223. Preserve vendor order, duplicates and spelling. Test narrowing separately. |
| Stored payment | The [cutover ledger](PROGRESS.md#payment-cutover-ledger-artifacts-are-the-default) records separate grant and stored proposal checks. A successful comparison covers only the tested role and inputs. |

See the [replacement gate](PORT_PLAN.md#declarative-authority-gate-before-c11)
for the remaining controls. The original C10d experiment inventory is preserved
at `git show 1f5879c43:go-impl/FOUNDATION_MAP.md`.

## C10b authority inventory and wire boundary (historical)

- AM advertises only `mission_resource_access`. AE/AV name four supported constraints, offline depth, delegate matchers and child-fanout controls. AB records five required binding strings and optional catalog digest; carrying them verifies no source.
- Approved entries and proposals have distinct Go types: proposal `capability_sources` remains opaque client content, never a derived binding. AM leaves entry/delegation/child/matcher extensions open; preserve them inside commitments without interpreting them. Constraints/amount/terminal-condition objects follow the declared closed schema.
- Known reference discrepancy, review pending: AM's max_amount schema is closed (lines 59–64), but its hand-written validator checks only amount/currency (209–218). Go refuses extra amount members rather than discarding them. This is stricter shape refusal, not demonstrated TS runtime parity.
- Existing field tags plus canonical roundtrip detect missing required fields, forbidden nulls and unsupported closed members without a second JSON-name schema. Required nullable pointers retain null; optional pointer collections retain present empty arrays. C10c checks authority semantics, provenance fields and anchors after private decoding.

## Required Intent fields in the frozen reference

- `goal` is nonempty and spans at most 4096 UTF-16 code units. Preserve spelling for commitment.
- `target_resources` contains 1–64 nonempty absolute URI strings. I uses `new URL`.
- `expires_at` uses Date.parse. Refuse expiry at or before admission and preserve the original spelling for historical checks.
- Refuse unknown members. I bounds bare semantic wire input at 65536 UTF-8 bytes before strict parsing. Check programmatic validation and submission envelope limits separately.
- KT alone does not establish missing, null, type, cardinality, UTF-16, malformed-time or URI coverage. D-02 and D-03 leave URL and date compatibility differences to verify explicitly.

## Record acceptance dependencies and deferred gates

1. C09 is representation only. Separate immutable approved-context members from mutable state/count/overlay observations. Map every DTO member and null/optional rule; unsupported profile fields must not become silently accepted data.
2. C10a repairs typed Intent decoding without changing C05–C08 semantics. C10b preserves original record presence/null facts in a typed, untrusted wire boundary. C10c depends on both, all semantic members and C03 anchors: check historical Intent without rejecting expiry merely because it is past, `created_at < expires_at <= intent.expires_at`, direct/core provenance and derivation consistency, not live approval authorization.
3. C11 invokes C10c-1 record consistency and the C10d-integrated authority semantics before accepting any snapshot; historical C10c-2 tests remain required regressions. No partially initialized public snapshot or acceptance from decoding/hash equality alone. Ownership and atomic replacement are separate observable Go guarantees. C10c-1 alone deliberately permits semantically invalid authority whose commitment matches.
4. D-05 keeps this scope direct/core. Parent/template/evidence/containment/discharge and other companion forms require later inventoried slices; refuse unsupported acceptance forms until implemented. Do not claim whole-MissionRecord parity from the subset.
5. Reference source authority establishment, policy clamp, rechecking expiry at commit, state transitions, counters, stores and trust checks still require later implementation. A structurally consistent record or detached snapshot does not authenticate the approver or confer authority.

## Reconciled foundation evidence

The foundation schedule above stays pinned to frozen TS
`0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`. Current TS comparison is separately
pinned to `d6ba390c848e77091c9781eb44a5d47a00c62105`. The
[reconciled Go checkpoint](PROGRESS.md#reconciled-checkpoint) records the donor
and replay hashes and the limits of the opt-in M3 path.

- Frozen TS and Go allow an empty `success_criteria` array. The current TS
  probe refused it with `invalid_request`. Decide new intake behavior while
  preserving historical parse, presence, original bytes and commitment checks.
- Frozen and current TS derivation probes mapped omitted and explicitly empty
  proposals alike for the selected policy. Keep presence and stored commitment
  tests separate from derivation results.
- The TS probes exercised selected functions directly. Go pair/set, storage
  and submission witnesses cover their stated paths. Full TS suites, live PDP
  and browser scenarios were outside the reconciliation run.

## Open coverage and evidence limits

These are the original C00 limits. See the [coverage plan](COVERAGE_PLAN.md) and [evidence log](PROGRESS.md) for the current schedule and results.

- Implementation status lives in PROGRESS.md; this map describes acceptance and evidence sources, not inherited completion. Scenario IDs 0–14 remain not-started. No TS runner or integration deployment was executed for the foundation map.
- Strict Unicode/overflow, Go marshalers, exhaustive Intent boundaries, self-contained record validation and alias-isolation tests need explicit new Go assertions. Track them as gaps until those slices demonstrate them; do not inherit donor green status.
- Full reference capability inventory/Phase 0 closure and D-01 acceptance remain open. Later profiles, canonicalDigest and additional typ consumers must be inventoried before their stages; this foundation schedule does not exclude them from the final port.
