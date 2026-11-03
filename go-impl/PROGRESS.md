# Clean Go port progress

## Library foundation readability: uncommitted; review pending

- **Worktree / HEAD:** `go-port-clean`, `.worktrees/go-port-clean`; C10b committed as `999dea804`. No push or main cutover.
- **Reference / freshness:** frozen TS `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`, unchanged. Fetch succeeded; origin/main is `99f5376a5`. The clean Go port remains branch-local; origin/main has no go-impl/PORT_PLAN.md.
- **Scope / preflight:** package guides, one external executable example, declaration order and repeated protocol discriminators; estimated 350–400 changed lines including tests/docs. No C10c/C11 implementation or commit authorized.
- **Discovery:** package docs distinguish task intake, commitments and untrusted records. The external kernel_test example parses a task at fixed time and computes the frozen Intent-vector hash, without claiming approval.
- **Reading order:** Intent semantic orchestration precedes language/time syntax helpers. MissionRecord composition, approval/operations and its predicate precede state/provenance details. No new packages, interfaces or DI machinery.
- **Protocol names:** ApprovalBasisDirect and the three AuthoritySource constants replace discriminator literals in record logic and typed fixtures. Existing MissionResourceAccess/state/anchor constants remain. Domain field access stays typed; no duplicate JSON-name registry. Literal wire fixtures/expectations remain independent of constants.
- **Compatibility:** declarations, comments and named values change, not validation rules, wire strings or commitments. C10b's documented closed max_amount discrepancy remains; record consistency and ownership are still unimplemented.
- **Verification:** shuffled tests twice, vet, fresh race tests, build, formatting and whitespace checks pass. External example matches the frozen hash; literal discriminator assertions pass; both package guides inspected with go doc.
- **Patch size:** 359 changed lines against C10b, including the untracked executable example and this checkpoint; below 400.
- **Next:** review this readability patch; commit only when asked. Preflight C10c separately, preserving historical-versus-intake validation. Phase 0 inventory/D-01 remain open; scenario IDs 0–14 remain not-started.

## Historical C10b checkpoint, subsequently committed as 999dea804

- **Worktree / HEAD:** `go-port-clean`, `.worktrees/go-port-clean`; C10a committed as `9b3b0747d`. No push or main cutover.
- **Reference / freshness:** frozen TS `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`, unchanged. Final fetch failed because the SSH agent could not sign; cached origin/main is `e527ee461`. No claim of fresh upstream state.
- **Preflight / scope:** C10b only, under the retained 400-changed-line cap. C10c consistency and C11 ownership remain separate reviewable slices; no commit authorized here.
- **Inventory:** frozen AE/AB/AV/AM paths and limitation recorded in FOUNDATION_MAP.md. One advertised RAR type; four constraints; offline/child delegation; per-action capability bindings. No profile engine implemented.
- **Representation:** authority maps replaced with typed entries, constraints and delegation. Approved entries and client proposals are distinct: client capability_sources stays opaque extension content, not a verified binding. Comments explain every field and trust boundary.
- **Extensions:** raw JSON survives only at explicitly open RAR/delegation/child/matcher extension points. Closed modeled objects refuse unrepresented members rather than silently dropping committed content.
- **Wire gate:** private decodeRecordJSON compares original canonical JSON with typed re-encoding. Existing tags express presence rules, without another field-name registry or map-based schema validator. All errors return a zero DTO.
- **Presence:** required nullable fields must be present, optional null is refused, present empty collections/strings survive, and null string-array elements cannot become empty strings. Canonically equivalent number spelling is accepted.
- **Evidence:** exhaustive required-member removal/null/wrong-type tests; malformed/duplicate/trailing JSON, unsupported profiles/types, nested loss, declared extensions and extension collisions. Hashes deliberately remain unverified and historical times unchanged.
- **Regression witness:** bypassing the canonical comparison made the lossy-shape test fail, including missing identity, forbidden null and unsupported profile acceptance. Comparison restored before final checks.
- **Known discrepancy / approval pending:** Go follows AM's closed max_amount schema and refuses extra amount members; the frozen hand-written TS validator permits them. Explicit refusal test added. Not a TS runtime-parity claim.
- **Verification:** complete shuffled tests twice, vet, fresh race tests and build pass. No TS runner, conformance-ledger edits, dependencies or external writes.
- **Patch size:** 381 changed lines including all three untracked Go files and documentation, against C10a; below 400. No implementation/test file hidden from the count.
- **Learning question:** why must an issuer-recorded capability binding and a client's same-named proposal member have different Go representations, even though both contribute bytes to commitments?
- **Next:** review C10b, including the schema/runtime discrepancy; commit only when asked. Preflight C10c separately. Scenario IDs 0–14 and Phase 0 inventory closure remain not-started/open; D-01 and retained decisions unchanged.

## Historical C10a checkpoint, subsequently committed as 9b3b0747d

- **Branch / worktree:** `go-port-clean`, `/Users/jakub/devel/mission-bound-authorization/.worktrees/go-port-clean`.
- **BASE:** `ce6f3e72483946f9786a092b0522380508d095a4`, origin/main at clean setup; retained despite upstream movement. No inherited Go code.
- **Last committed checkpoint / HEAD:** `7c3944fb7`, approved C09 (382 changed lines). Earlier checkpoint history remains unchanged; no main cutover or push.
- **Frozen TS reference:** `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`; `src/` tree `27fb0be7ae9a51d74a3d598a3e77dc5992e1820e`. Fetched origin/main at `4081e4d26`; no baseline repin.
- **Rejected C10:** learner rejected dynamic-map schema validation and insufficient explanatory comments. Both uncommitted record files and their checkpoint are preserved outside this worktree at `.worktrees/go-port-c10-rejected/`; they are not active code or an accepted capability.
- **Authorization / preflight:** learner approved typed Intent repair first, then separately reviewed typed record work, retaining 400 changed lines per patch. C10a estimated 250–350 including tests/docs; no commit or next-slice implementation authorized here.
- **Reading:** frozen kernel/intent.ts validateMissionIntent and validateMissionIntentObject, lines 450–552; FOUNDATION_MAP.md C05–C08 contracts; current Go required/context/limit/language/anchor tests. Installed Go JSON v2 UnmarshalFunc/WithUnmarshalers contracts inspected; no TS runner executed.
- **Typed boundary:** MissionIntent's existing Go fields/tags are the schema, with no duplicate wire DTO, dynamic-map field access or JSON-name dispatch. Core ParseStrict remains the generic I-JSON gate; its decoded value is unused by domain validation. Generic canonicalization/JSON and the existing untrusted C09 authority maps are not rewritten in this slice.
- **Null/presence:** concrete typed unmarshalers refuse present null optionals before nil can mean omission; the string hook also refuses null prose-array elements before they become valid empty strings. Present empty strings/arrays retain non-nil pointers. These hooks are Intent-specific, not suitable as blanket rules for record fields that allow null.
- **Named-field semantics:** language syntax, prose cardinality and requested derivation integrality now check GoalLang/TaskBounds/SuccessCriteria/RequestedDerivationLimit directly. Existing goal/resource/time rules remain; no Go integer-width ceiling, date/URI deviation or approval behavior added.
- **Comments:** explain the schema/trust split, *string versus **T destinations, omitted/null/present-empty examples, nested string-hook propagation, original commitment content and why disclosure metadata is not permission. The generic helper has a closed concrete type constraint, not dynamic JSON values.
- **Tests retained:** all C01–C09 tests unchanged, including wrong types/nulls/unknowns, UTF-16/date/URI bounds, all optional-presence combinations, finite binary64 limits, BCP47 cases, transport-versus-semantic size, canonical bytes and anchor roundtrips.
- **New assertions:** public ParseMissionIntent refuses each null optional and null prose elements at the intended wire gate with zero result; present empty purpose/prose roundtrips without presence loss. Fixtures use literal malformed JSON, not a second dynamic domain model.
- **Regression witnesses:** allowing optional null made all five optional-null assertions fail with accepted Intents; removing nested string-hook propagation accepted null prose elements and failed both element assertions. Both behavioral defects restored before final verification.
- **Verification:** Go 1.27.0 complete shuffled tests twice, vet and fresh race tests pass; final build/format/whitespace checks recorded before handoff. No dependencies, manifests, draft/conformance changes or external writes.
- **Patch scope / size:** intent.go, new intent_json.go/intent_json_test.go, PORT_PLAN.md, FOUNDATION_MAP.md and this checkpoint, against C09 including both complete untracked files: 165 additions + 73 deletions = 238 changed lines, below 400. Cumulative net from BASE including new files: 2053 added lines across 21 files; intervening commit stats inspected, no oversized checkpoint/import.
- **Capability status:** C05–C08 / INT-01–04 decoding implementation repaired, not a new conformance claim. C09 representation and inspected MOD-02 state/expiry predicates retained; record consistency and ownership remain unimplemented. Scenario IDs 0–14 remain not-started.
- **Revised sequence:** C10a typed Intent repair; C10b typed untrusted record boundary and inventoried authority-entry representation, with mandatory sizing; C10c complete private consistency gate; C11 owned acceptance only after that entire gate. No partial decoder may claim an accepted record.
- **Deferred:** authority-entry variant inventory/types, record required/nullable/optional wire checks, provenance/ceiling/anchor consistency, ownership, IDs, lifecycle, trust, storage, issuance and runtime. The rejected validator's tests must be retained/adapted when rebuilding C10b/C10c, not treated as completed coverage.
- **Review / learning:** review and explain-back pending. Question: why must purpose:null be refused while an omitted purpose and purpose:"" remain distinct valid requests, and why must [null] not become [""] before hashing?
- **Open decisions:** Phase 0 inventory closure and D-01 remain open; D-02/D-03, C08 ASCII-first deviation and D-05 direct/core scope retained. Broader inventory and normative conformance remain separate work.
- **Next:** review C10a against `7c3944fb7`; commit only when asked, then preflight C10b separately. Stop here.
