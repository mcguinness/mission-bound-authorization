# Go port roadmap

[Current status and decisions](README.md#where-we-are) · [Design](ARCHITECTURE.md) · [Evidence](PROGRESS.md)

## Roadmap

**Current work is authenticated approval (Q5).** The four library repairs
and the [external preview comparison](PROGRESS.md#external-preview-comparison)
are complete. Step five of [custom derivation](#custom-derivation-plan)
continues here. The issuer can privately check a decision against the terms
shown to a reviewer. That check has no storage or activation effects.

**Resume with identity binding at intake.** Retain the verified requester,
client and presenter with the original submission. Test that a substituted
identity fails review even when the candidate is unchanged. Keep Subject
selection independent of request hints. Apply the [library design criteria](ARCHITECTURE.md#library-design)
and reference comparisons to each subsequent capability.

Continue on `go-port-reconciled` in `.worktrees/go-port-reconciled`. Start from the [working M3 example](README.md#where-we-are). Each milestone describes an outcome. Use the [implementation queue](#implementation-queue) for order and the [coverage plan](COVERAGE_PLAN.md) for the behaviors that must be accounted for before completion.

| Milestone | Demonstration |
| --- | --- |
| M1 Foundations | Parse Intent, preserve original inputs and verify commitments after a round trip. |
| M2 Authority | Narrow against trusted policy. Show why two different proposals can yield the same candidate and why a missing restriction must fail. |
| M3 Submission | Configure the issuer outside the library. Retain the exact submission or reject the whole request without inserting it. |
| M4 Mission Shaper | From structured task requirements, propose Intent and optional authority. Surface missing coverage instead of silently promising the whole task. Keep direct submission available. |
| M5 Approval | Show requested versus permitted authority, authenticate the approver and recheck policy before activation. |
| M6 Lifecycle | Persist and recover a Mission. Demonstrate suspension, resumption, revocation and expiry under concurrent updates. |
| M7 Issuance | Obtain a constrained token through OAuth and verify caller, audience, claims and lifecycle at the receiver. |
| M8 Enforcement | Permit one region and refuse the other before any side effect. Check business permissions independently. |
| M9 Companions | Exercise delegation, attenuation, containment, signals and evidence across trust boundaries. |
| M10 External application | Complete the [two-region example](README.md#what-success-looks-like) from a separate package using only documented APIs. No payment fixtures or private helpers. |
| M11 Coverage | Account for every frozen and current capability and scenario. Track each reference separately from draft conformance and Go-specific guarantees. |

For each operation identify the trusted configuration, independent host checks and second model. Follow the [integration gates](ARCHITECTURE.md#learning-sequence-and-integration-gates), not milestone numbering, for implementation order.

## Stored record admission compatibility baseline

Default admission checks the wire envelope, record relationships and original
JCS commitments before selecting a stored role. The host registers the embedded
payment schema and CEL for recorded grants and stored proposals separately;
proposal intake is a different contract. Unknown types refuse. The public DTO
is unchanged and direct decoding is not validation.

Each contextual `{entry,target_resources}` is bounded to 65,536 bytes and a
nesting depth of 64. Only accessed numbers have CEL exact-number, token and
exponent limits. A conversion error refuses even if CEL masks it. The default
CEL budget is 50,000 per evaluation; exhaustion is not a semantic denial.
The default has no whole-record byte limit. The deprecated
`NewPaymentRecordGateValidator` retains its 65,536-byte whole-record check
before parsing, then delegates to the same validator. Hosts using the default
must bound whole records separately and preflight their original stored
bytes before deployment. See PROGRESS.md for approved differences and frozen
comparison evidence. Neither admission nor matching commitments establish
source authenticity, approval or runtime permission.

## Independent pins

| Role | Git identity and use |
|---|---|
| F, frozen TS | `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`. The same `src` tree `27fb0be7ae9a51d74a3d598a3e77dc5992e1820e` is available at `85a5ed2d2`. Preserve regressions and explain differences. |
| U, reviewed main and Git base | `d6ba390c848e77091c9781eb44a5d47a00c62105`. Use this revision for current behavior, configuration, root vectors and tests. |
| Go donor | `go-port-01n` at `4d3c8f2f0ad36b4a6dedac74fc492ab3dfb0b8ec`. Keep this reference intact. |
| Reconciled starting point | `c615935efeb286d75a44fbcc0a570b95df471636`. All 55 donor patches replayed on U. Go tree and submission workflow match the donor. Earlier checkpoint IDs in the evidence log retain their original meaning. |

The full port includes the Acme payment flow through execution, delegation, revocation and evidence, plus the external two-region application. Keep every F obligation visible when U changes or retires it. For each change, compare the same input at the same boundary in F, U and Go. Record the observed result, refusal stage, state change, test and decision. A draft rule, parser result and running service each require their own evidence. A valid digest alone grants no authority.

## Implementation queue

Phase 3 reviewed the 9,413 commits in `F..U` and grouped the work into 130 capabilities. File matches guide investigation. Close a row only with named evidence at its receiving boundary, or record the approved difference and remaining risk. The local Phase 3 register provides source paths and history leads by ID. The [coverage plan](COVERAGE_PLAN.md) carries the obligations independently of those local notes.

| Order | Work | Evidence before advancing |
|---|---|---|
| Q0 Preserve M3 | Keep the opt-in issuer and legacy entry points. Run [interop](interop/check.sh) and both Go modules. | Keep 30 present proposals per pin, metadata, four current registrations, 24 URI cases and the regional example. Check issuer readback and refusal without insertion separately. |
| Q1 M1/M3 | Characterize Intent admission, original bytes and anchors before changing behavior. | See [intake characterization](#intake-characterization). Distinguish an omitted proposal, explicit `[]` and invalid present bytes through readback and commitments. |
| Q2 M2 | [Characterization results](PROGRESS.md#phase-53-authority-derivation) extend [der-01](../vectors/mission-resource-access/derivation.json) and [TestResourceAmounts](kernel/resource_set_test.go). | Keep both sibling orders on both sides, disjoint actions, malformed siblings, missing restrictions, cancellation and all-or-nothing failures. See D02 for the private rules. |
| Q3 M2/M3 | Use [the retained two exact URIs](interop/regions.json) and a separately supplied east-only ceiling in the [Phase 5.5 proof](PROGRESS.md#phase-55-regional-derivation). | Return exactly east, independently verify both bounds, leave pending bytes intact and flag missing west. A west-only ceiling yields west alone. Check no overlap, wrong target and failure. Distinct proposals may yield the same candidate while retaining distinct commitments. This private proof is separate from the [public preview](DERIVATION_PLAN.md). Neither activates a Mission. |
| Q4 M2/M4 | Establish trusted policy selection, revision and transform declarations before discovery and shaping. | Exercise U canonical identity-only behavior for undeclared transforms. Reject unavailable policy. Preserve the private host's total cost bound across targets. Demonstrate the same review shape from submission through derivation with `pr` and `paths` intact (AR-07). |
| Completed prerequisite | [Repair the library boundaries](#library-repair-plan). | Demonstrate a second domain from a separate Go module using only documented contracts. |
| Completed prerequisite | [Support explicitly configured custom preview](#custom-derivation-plan). | [Standalone and retained comparison](PROGRESS.md#external-preview-comparison) covers the independent application’s single-pair review cases. |
| Q5 M5/M6 (active) | Implement authenticated disclosure, approval and durable state together. | Check requester, Subject and approver independently. Bind candidate and revisions, commit once, reopen and race both stores. AR-03 applies before trusted writes or recovery. |
| Q6 M7/M8 | Connect real OAuth issuance to enforcement. | East succeeds once. West, drift, replay, stale status and wrong caller have zero protected effects. Test concurrent first issuance, contract and lease together. |
| Q7 M9–M11 | Finish companions, external application and coverage review. | Run frozen S00–S14 and current S15. Resolve skipped or excluded cases, product scope and remaining differences individually. Keep live PDP and browser results separate from collection. |

### Library repair plan

Start with the existing [submission and preview](README.md#where-we-are).
These steps describe outcomes. Split each into reviewable patches under the
[patch gates](#patch-and-learning-gates). Keep both constructors and the
legacy payment path available throughout.

1. **Make public contracts discoverable.** Start in `kernel/submission.go`.
   Split the grouped field declaration without reordering fields. Verify that
   ordinary `go doc ./kernel.SubmissionConfig` shows `Type`, `Schema` and
   `Policy`. Add task-oriented package overviews and runnable external examples
   for admission, direct preview, retained submission and snapshot recovery.
   Link issuer preview to the kernel's limits. Apply the
   [reader test](ARCHITECTURE.md#public-contract-review) to both preview paths.
2. **Separate submission from persistence.** Let a host reuse compiled rules
   directly and through a submission-only service. Keep persistence methods
   off that service. On existing constructors, return a classified error for
   unavailable storage. Test that submission works without a database and
   unsupported calls leave state untouched. Define pending limits, expiry
   and cleanup before long-lived use.
3. **Make stored records configurable.** Expose a concrete compiled record
   model with distinct stored proposal and grant rules. Keep exact bytes and
   isolate payment defaults. Check issuer ownership, historical model pins and
   provenance on insert, reopen and both sides of conditional updates (AR-03).
   Refuse an unavailable or incompatible model without fallback. Keep historical
   verification separate from current policy selection.
4. **Prove reuse in a separate Go module.** Document local module resolution
   and the JSON v2 toolchain. Configure a `code_review` type with repository,
   PR and paths using public APIs. Exercise intake and bounded preview without
   importing issuer or SQLite. Verify containment against both inputs and
   reject a widened result. Preserve the same shape in a separately admitted
   record fixture. Reopen it byte-for-byte with SQLite and an alternate store.
   Test wrong issuer, changed model and stale writes. Use no private helpers,
   payment fixtures or edits to the library from the consumer. Retain the
   regional and payment regressions. Record missing semantics as open work
   under AR-01 and AR-07.

### Custom derivation plan

Use the [custom derivation contract](ARCHITECTURE.md#custom-derivation).
Each stage has its own acceptance test. Keep Resource Access behavior and
unconfigured custom refusals unchanged throughout.

1. **Private proof.** Exercise one pair from PR 17 and a second domain with
   different target and permission members through the same private rules.
   Compare exact carriage with intersection. Inject a candidate wider than
   only the proposal, then only the ceiling. Both must fail without output.
   Check altered scope, missing restrictions and malformed permissions.
2. **Exact preview.** Expose opt-in whole-entry equality for one configured
   type with an explicit target. Test reordered keys, reordered arrays,
   missing versus explicit fields and invalid siblings. Defer mixed types
   and targetless entries. Preserve the aggregate 64-pair limit.
3. **Literal intersection.** Expose the proved operation after both containment
   controls pass. Test cancellation, ownership, disjoint entries and late
   failure. Keep the kernel's 1024-byte entry bound even when the caller
   admits larger proposals.
4. **Consumer verification.** Run the same review inputs through the standalone
   kernel and the retained request API. Compare results with the independent
   application. Keep the standalone test free of issuer and SQLite imports.
5. **Approval integration (Q5, in progress).** [Private review binding](PROGRESS.md#private-review-binding)
   rechecks the disclosure against retained inputs and current trusted policy.
   Next bind verified requester, client and presenter at intake. Carry those
   identities through review and enforce current terms inside atomic consumption.

### Authenticated review and approval

Give reviewers an authenticated disclosure path. Verify
requester, client, presenter, Subject and approver independently. Test an
unrelated reviewer, changed terms and expiry during approval. Race two
approvals and force a write failure to test rollback. Require one successful commit
under contention and no partial state on failure, including the bound code
for direct OAuth. Continue with authorized lifecycle commands, issuance and
enforcement under the [runtime gates](ARCHITECTURE.md#runtime-approval-and-issuance).

### Intake characterization

[Q1 characterization](PROGRESS.md#phase-52-intent-and-proposal-presence) uses the [same four inputs](interop/intent-presence.json) at both TS pins and in Go. U retired the entire `success_criteria` member in `4453e9fae`. Changing shared validation would also affect historical records. Keep new intake and verification separate. Q2 records observed differences independently of the D02 decision.

### Open decisions

Phase 5.4 implements D01 and the private part of D02. Other choices remain open. Record the decision, scope, evidence and affected IDs in [PROGRESS.md](PROGRESS.md) before relying on it. D01–D08 below are reconciliation IDs distinct from historical D-01 and upstream PLAN numbers.

| ID | Boundary | Proposed treatment and remaining choice |
|---|---|---|
| D01 | New Intent | Reject any present `success_criteria` at shared intake. Verify historical records separately. |
| D02 | Derivation | [Private rules](PROGRESS.md#phase-54-intake-and-private-derivation) cover mapping, conflicts and canonical identity. See the [Q4 private proof](PROGRESS.md#phase-56-policy-selection) for selection and revision checks. |
| D03 | Identity | Require authenticated requester and client binding and trusted Subject selection. Define self-approval, workload representatives, freshness and disclosure. |
| D04 | Durable approval | Specify model and policy pins, implied fields, legacy reads, event atomicity and recovery. Reject unavailable pins. |
| D05 | Extensibility | [Custom derivation](#custom-derivation-plan) supports opt-in exact matching and literal permission intersection. [Consumer verification](PROGRESS.md#external-preview-comparison) covers PR 17. Policy revision checks are private and transaction integration remains open. Keep discovery metadata and generic policy selection private. |
| D06 | Legacy migration | Keep both constructors. Current TS accepts empty vendors, duplicate vendors and unknown action where configured Go refuses. Those differences were accepted for opt-in only. Require new evidence and approval before any legacy change. |
| D07 | Release scope | Decide governed and standing policy, progressive drawdown, device, deferral, join, provenance and AAuth separately. Scheduling later leaves the obligation open. |
| D08 | Following main | Review each complete increment as below. Decide when to promote the reviewed current pin independently of Git ancestry. |

### Following main

1. Fetch origin, record the candidate SHA and verify U is its ancestor. For diverged history, identify both sides and inspect replacements before proceeding. Enumerate `git rev-list U..candidate` with actual SHAs, including side commits and merges. Inspect merge resolutions, draft and decision changes as well as code, tests, configuration and vectors.
2. Route each change to existing coverage IDs or add a new obligation. Compare affected tests at U and the candidate, keep F regressions, and run `go-impl/interop/check.sh <candidate>`. Record skips, differences and required Go work separately. Preserve prior receipts.
3. Rebase the development branch at a reviewed checkpoint, preserving the donor. Check range-diff, Go and workflow changes, then rerun both Go modules and interop. A clean replay cannot establish behavioral compatibility. Update the reviewed U pin here and in the runner together only after disposition of the delta.

### Historical setup

C00 started `go-port-clean` at `ce6f3e72483946f9786a092b0522380508d095a4`. Its setup instructions are preserved at `c615935ef:go-impl/PORT_PLAN.md`. The earlier donor `3b3fd36db`, abandoned reconstruction `9feac0463` and historical decisions at `91a0ffc31` are research references. Do not restart C00 or import earlier completion claims.

## Patch and learning gates

- For a public capability, record the independent caller and the result of
  [public contract review](ARCHITECTURE.md#public-contract-review). Check the
  example from outside the package and inspect its imports with `go list -deps`.
  Track usability, reference parity and draft coverage separately.
- Check the [architecture remediation register](PROGRESS.md#architecture-remediation-register) before scoping and at review. Record affected IDs (or why none), tests and remaining gaps. Block overdue repairs, new domain shortcuts and unsupported closure claims. AR-03 precedes any new trusted consumer of creation, recovery or CAS. AR-04 precedes each boundary switch or removal.
- Require AR-07 before integration or generic claims. The second-model proof may be a separately scoped, immediately following patch with no intervening production expansion. Show a working first-model baseline. The second type may add private native rules, artifacts, registration and tests. Keep the shared Mission orchestration and the first model's code and tests unchanged.
- One runnable capability, its trust-boundary tests and a short progress update per patch. No inherited scaffolding just to remove it later.
- Before writing code, state the question, exact pinned reading, supported/refused/deferred inputs, observable acceptance, file scope and estimated additions plus deletions.
- Keep the Mission envelope and Intent concrete in Go. Configure actions and reusable constraints as data. Isolate distinct authority types behind private, consumer-owned interfaces. No domain dispatch in shared code, request-supplied policy or public plugin API. Preserve original JSON and presence for commitments; comment trust boundaries.
- Target 100–300 changed lines. The hard ceiling is 400, including tests, fixtures, documentation, generated/new/untracked files and deletions. Estimates are subject to this limit.
- A small standalone private sub-capability qualifies if fully safe within scope: validate inputs and outputs, test success and refusal, and explicitly reject unsupported semantics. This is not AR-01 closure. If it will not fit, stop before implementation and propose a coherent split or request an explicit exception. Never drop checks to meet a line target.
- Measure the entire patch from the last approved checkpoint, not the last edit. Review the combined tracked/staged delta to that checkpoint plus complete untracked files; count actual additions plus deletions for that same file set. Ordinary working-tree numstat misses new files. Reject binaries unless separately approved.
- The eventual commit must contain exactly the reviewed file set/content. Changes after approval require renewed review/checks. One accepted patch per commit; no combined 800-line checkpoint, donor merge/cherry-pick or blanket donor-directory restore.
- Also inspect the cumulative diff from the current Git base and each intervening commit's full stat. Report cumulative size separately: the port grows, but net diffs must not hide oversized intermediate imports or removals.
- Default: stop for review, commit when asked, then start the next patch only when authorized. No new uncommitted code on an unreviewed slice. A separately saved approved patch is possible only by explicit agreement.
- For code checkpoints, use the declared Go toolchain: `go -C go-impl test -count=1 ./...`, `go -C go-impl vet ./...`, formatting and whitespace checks. Add race/integration/browser checks at the relevant boundaries. Prove regression tests fail for the relevant defect and pass after the fix; a build failure is not coverage.
- Keep code review, verification, commit state and learning confirmation separate. Give pinned reading, inspectable inputs/outputs, a refusal case and one explain-back question per slice. Never infer learner understanding from green tests.
- Keep progress concise; add detailed capability/scenario rows when inspecting those surfaces, retaining stable CORE/INT/MOD/STACK/SPEC and scenario IDs. Broad inventory closure stays open; a thin checkpoint is not evidence of completeness.

## Initial sequence

Historical C01–C11 plan, not the current queue. The zero executions at C10d-0
predate the nine-case runner and the [stored-record comparison](PROGRESS.md#payment-cutover-ledger-artifacts-are-the-default).
Neither demonstrates parity for issuer submission.

Old R IDs are retired, not renumbered successes. Estimates include tests and progress. See PROGRESS.md for active status and FOUNDATION_MAP.md for exact frozen inputs and explicit gaps.

| Patch | Learning question / delivered boundary | Acceptance / estimate |
|---|---|---|
| C00 | Where does clean history start? | Exact origin base; no Go import; short plan, fresh checkpoint and frozen foundation map. 210–300 lines estimated; smaller allowed. |
| C01 | Which JSON can safely reach commitment code? | Go 1.27 stdlib-only module plus strict parser; refuse duplicates, trailing input, invalid Unicode/noncharacters and binary64 overflow; valid boundary tests. No anchor/kernel API. 170–260 lines. |
| C02 | How do equivalent JSON values become identical bytes? | JCS through strict parsing; ordering, numbers and strings; explicit tested Go/raw/custom-marshaler semantics. No hashing. 140–240 lines. |
| C03 | What exactly does a Mission anchor commit to? | Concrete private `{typ,iss,value}` envelope, SHA-256/prefix, compute/verify together; exact byte/hash fixture and issuer/type/value tamper tests. Not authenticated approval. 180–300 lines. |
| C04 | How do we prove compatibility beyond one example? | Remaining pinned goldens and deterministic fail-fast sampled invariants; no ignored errors or old test-file dump. Split by property group before work if necessary. 180–300 lines. |
| C05 | What is the smallest valid semantic task? | Required typed Intent; complete field/date/URI/UTF-16 validation, bounded wire admission, programmatic validation and commitment roundtrip; unsupported optionals refused. No raw-map facade. 300–400 lines; mandatory preflight sizing. |
| C06 | Which context is disclosure, not authority? | Presence-preserving purpose/task_bounds/success_criteria with wire/null/type/array/commitment tests. 180–300 lines. |
| C07 | What ceiling is the client requesting? | Requested derivation limit, finite integral binary64 rules and size-expansion regression; transport admission distinct from semantics. 160–280 lines. |
| C08 | What does language metadata establish? | goal_lang with complete syntax/Unicode checks; metadata is not authority. 120–240 lines. |
| C09 | Which facts were approved versus observed? | Untrusted record DTO/wire/null/time semantics and state/freshness predicates, including expiry equality. No snapshot approval claim, ID stub or transitions. 220–340 lines. |
| C10a | How can typed Intent decoding preserve omission without accepting null? | Repair C05–C08 decoding using MissionIntent as the schema, typed null-refusal hooks, named-field semantic checks and explanatory comments; retain every existing boundary/commitment assertion. No record acceptance. 250–350 lines. |
| C10b | How does a typed record retain required, nullable and optional wire facts? | Typed direct/core wire boundary and inventoried authority-entry representation; comment fields and distinguish omitted/null/empty inputs. Inventory frozen authority variants before choosing their types; no map-based schema validator or accepted snapshot. 300–400 lines; mandatory preflight sizing/resplit if needed. |
| C10c-1 | Is the decoded record consistent with its commitments? | PRIVATE record consistency over C10b: historical Intent/time, provenance/source-policy presence, identifiers, counters/ceilings, proposal/hash pairing and all anchor equality/refusal tests. No authority-semantic or accepted-record claim. 300–400 lines including tests/docs; mandatory preflight sizing. |
| C10c-2 | Do the recorded authority fields describe supported authority? | PRIVATE supported authority semantics: actions, amounts, constraints, selectors, child controls and binding contents. Inventory actual proposal-versus-derived rules and extension handling before implementation; compose with C10c-1 and refuse incomplete validation. 250–400 lines estimated; mandatory preflight/resplit. |
| C10d-0 | Which authority boundaries can be replaced, and on what evidence? | Local notes/authority-feasibility source/caller map and experiment: 26 Go artifact cases, output/commitment checks and vet pass; nine frozen TS comparisons prepared, zero executed after a new guardrail denial. Inventory/feasibility is not production completion. |
| C10d-1 | How is an authority model admitted without trusting caller-selected policy? | PRIVATE generic original-JSON representation, trusted model/artifact identity and small consumer-owned schema/policy seams. Refuse unknown identity/operation, missing policy and malformed/default/undefined results; no fallback model or defaults that alter commitments. Keep existing validators active. 180-300 lines; preflight required. |
| C10d-2 | Can artifacts express the reference proposal and recorded-grant contracts? | Port separate schema/semantic artifacts against pinned AM/AV/AB comparisons, preserving extensions and binding-content rules. Include model-valid post-transform output and exact original-content/JCS tests; split by coherent admission boundary within 400. No full derivation/runtime port here. |
| C10d-3 / early C10d-2p | Can another domain be added without changing domain Go code? | Owner advanced the narrow rule-of-two proposal proof: payment subset plus illustrative code_review artifacts through real private schema/CEL/model.evaluate, test-only host composition. Full reference C10d-2 admission, production provisioning/integration and transformations remain deferred; this does not close full C10d-3. Proof and adapter are separate commits under the 400 changed-line cap; exact closure counts are recorded in PROGRESS.md and the closure report. |
| C10d-4 | Can the old domain machinery be removed without losing a boundary? | Integrate generic admission with C10c-1 consistency, preserve every C10b/C10c-2 regression, compare each replaced boundary against frozen behavior and approved deviations, then remove superseded structs/validators only for that boundary. Mandatory sizing/resplit including deletions. |
| C11 | How does an accepted snapshot prevent aliasing? | Only after C10c-1 consistency AND C10d integrated authority admission: owned state, detached views/buffers, JSON integration, zero-value refusal and atomic replacement tests. Consistency is not authenticated approval. 220-360 lines. |

C01–C04 build the former core foundation, not merely its migration. C05–C08 map to P1a-01/INT-01–04; C09–C11 to P1a-02/MOD-01 and the inspected state/expiry subset of MOD-02. No identifiers, lifecycle, storage or issuance hidden in record slices. Preserve the Acme inputs across slices. Neither C05 nor C10 may expose partially validated trusted APIs to fit the ceiling.

C10 was split into C10a–C10c after the learner rejected the uncommitted map-driven validator and approved a typed, commented repair. C10a repairs Intent first; C10b remains an untrusted wire boundary. The learner subsequently approved C10c-1 record consistency followed by C10c-2 authority semantics; C11 must wait for both, never treating commitment equality as semantic validation. Review and commit each slice separately.

## Declarative authority gate before C11

Historical design record. The selected schema and CEL adapters now run in Go. See the [regression controls](COVERAGE_PLAN.md#regression-controls) for the obligations carried forward.

The pre-C10d production checkpoint was `ea9fc9f8f210c32d689aa48dc64bc009258b33f3`, not the prototype. C00-C10c-2 remain historical capabilities, not retroactively artifact-based implementations. C10d refines P1a-02/MOD-01 before ownership; later derivation/projection, source trust, request matching, runtime and companions stay at their existing stages.

GO-to-implement permits the bounded private C10d-1 seam. GO-to-replace is separate: before switching or removing each boundary, require executed parity comparisons, compatibility evidence and retained Go regressions (AR-04). The owner selected CEL plus JSON Schema; specific Go libraries/versions and production integration remain implementation decisions. OPA remains historical comparison evidence, not a planned dependency. The nine-case frozen runner passed at the pinned reference. See PROGRESS.md for the separate stored-record comparison.

Keep Cedar possible without adding it now: consumer-owned interfaces distinguish decision evaluation from structured authority transformation, expose no engine-native types, and refuse unsupported operations without fallback. A future Cedar adapter may implement decision evaluation without pretending to implement transformations; no universal policy-artifact portability is promised. CEL artifacts are engine-specific and their identity must be pinned.

The isolated CEL comparison passed the shared 26 model fixtures, 12 output refusals, 11 failure cases and eight production commitment paths, but its harness was not retained locally. Production integration must reproduce these checks and address JSON numeric conversion beyond the prototype's int64 bridge, active cancellation and evaluation limits. These are implementation acceptance checks, not reasons to restart engine selection; do not silently narrow frozen JSON behavior.

Output contract: a decision has a boolean allow; successful value-bearing operations must return model-valid output; decision-only operations and denials must not return authority. Undefined, malformed, unknown or error results fail closed. Preserve omitted/null/empty facts, order/duplicates, decimal strings and declared extensions under production strict admission and JCS; never normalize/default committed input. Trusted artifact identity is deployment-owned, not caller policy or an unauthenticated content hash.

Memory/CPU isolation and interruption of schema/native helper work are unproven. The experimental decimal helper's necessity is unproven; neither it nor the prototype decoder is automatically production-ready. Preflight any code move/import with the full tests/artifacts/dependencies/deletions/docs count; the 400-line ceiling remains unchanged. See local notes/authority-feasibility/{REPORT,INVENTORY}.md for executed versus inspected evidence and deferred boundaries.

## Continuing obligations

Retain CORE, INT, MOD, STACK and SPEC evidence alongside the coverage IDs. Preserve D-02/D-03 and D-05 direct/core record scope. The historical D-01 acceptance and broad coverage closure still need evidence. Track browser/BFF sessions, CSRF, operational surfaces and evaluations throughout delivery. Reused browser code must run against Go. Keep original tests and document approved differences. No push, main cutover or upstream write without separate authorization.

## Checkpoint updates

At each checkpoint update [Where we are](README.md#where-we-are) with the milestone, developer-visible limit, next action and any owner decision. Distinguish local tests from committed proofs and integrated behavior. Put commands and results in [the evidence log](PROGRESS.md), not a second dashboard. Update the roadmap only when outcomes change and the architecture when a boundary changes.

Stop at the end of authorized work. Present the patch against the accepted checkpoint, cumulative history and verification. Commit and advance only with authorization.
