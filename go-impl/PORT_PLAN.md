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

Use the [implementation queue](#implementation-queue) for order and the
[coverage plan](COVERAGE_PLAN.md) for obligations. The milestones below
describe outcomes. Start with the [regional example](README.md#where-we-are).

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

The [coverage plan](COVERAGE_PLAN.md) groups 130 capabilities from the
9,413 commits in `F..U`. Close a row only with named evidence at its receiving
boundary, or record the approved difference and remaining risk.

| Order | Work | Evidence before advancing |
|---|---|---|
| Q0 Preserve M3 | Keep the opt-in issuer and legacy entry points. Run [interop](interop/check.sh) and all three Go modules. | Keep 30 present proposals per pin, metadata, four current registrations, 24 URI cases and the regional example. Check issuer readback and refusal without insertion separately. |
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

Keep both issuer constructors and the legacy payment path available.
The completed repairs have four continuing regression checks.

| Contract | Evidence |
|---|---|
| A caller can discover configuration and refusal behavior from Go documentation and runnable examples. | [Public API discoverability](PROGRESS.md#public-api-discoverability) |
| The host can share immutable admission rules and bound pending requests without a database. Unavailable storage leaves state untouched. | [Submission without persistence](PROGRESS.md#submission-without-persistence) |
| Distinct stored proposal and grant rules preserve original bytes. Check issuer, historical pin and provenance before insert, on reopen and on both sides of conditional updates. | [Configured archives](PROGRESS.md#configured-archives) |
| An external application can register code review, use the kernel without issuer or SQLite, and separately reopen snapshots with both stores. | [External review consumer](PROGRESS.md#external-review-consumer) |

### Custom derivation plan

Keep [custom preview](ARCHITECTURE.md#custom-derivation) opt-in. Preserve
Resource Access behavior and refusals for admission-only custom types.

1. [Private proof](PROGRESS.md#private-permission-intersection) checks each bound
   independently in two domains.
2. [Exact preview](PROGRESS.md#opt-in-exact-preview) compares complete entries
   and preserves proposal bytes. Keep the aggregate 64-pair limit.
3. [Permission intersection](PROGRESS.md#opt-in-permission-intersection) keeps
   the 1024-byte entry bound and discards all output on cancellation or late failure.
4. [Consumer verification](PROGRESS.md#external-preview-comparison) compares
   standalone and retained previews with the independent application.
5. [Private review binding](PROGRESS.md#private-review-binding) begins Q5.
   Complete the identity and transaction checks below.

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
3. Rebase the development branch at a reviewed checkpoint, preserving the donor. Check range-diff, Go and workflow changes, then rerun all three Go modules and interop. A clean replay cannot establish behavioral compatibility. Update the reviewed U pin here and in the runner together only after disposition of the delta.

The [foundation map](FOUNDATION_MAP.md) covers the original C01–C11 work.
For retired estimates, earlier donors and setup history, see
`git show 1f5879c43:go-impl/PORT_PLAN.md`. Old R IDs remain retired.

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

## Declarative authority gate before C11

The [foundation map](FOUNDATION_MAP.md) records the historical switch from
typed authority validation at `ea9fc9f8f210c32d689aa48dc64bc009258b33f3`
to separate schema and CEL artifacts. Keep the [regression controls](COVERAGE_PLAN.md#regression-controls)
and [payment cutover evidence](PROGRESS.md#payment-cutover-ledger-artifacts-are-the-default).
Stored-record comparisons cannot establish issuer submission parity.

Before replacing any boundary, execute its compatibility comparisons and
retain the Go regressions (AR-04). The isolated CEL prototype exercised 26
model fixtures, 12 output refusals, 11 failure cases and eight commitment
paths. Its harness was not retained. Reproduce the relevant checks in the
production path, including numeric conversion beyond int64, cancellation
and evaluation limits. Memory and CPU isolation and interruption of schema
and native helper work remain unproven.

## Continuing obligations

Retain CORE, INT, MOD, STACK and SPEC evidence alongside the coverage IDs. Preserve D-02/D-03 and D-05 direct/core record scope. The historical D-01 acceptance and broad coverage closure still need evidence. Track browser/BFF sessions, CSRF, operational surfaces and evaluations throughout delivery. Reused browser code must run against Go. Keep original tests and document approved differences. No push, main cutover or upstream write without separate authorization.

## Checkpoint updates

At each checkpoint update [Where we are](README.md#where-we-are) with the milestone, developer-visible limit, next action and any owner decision. Distinguish local tests from committed proofs and integrated behavior. Put commands and results in [the evidence log](PROGRESS.md), not a second dashboard. Update the roadmap only when outcomes change and the architecture when a boundary changes.

Stop at the end of authorized work. Present the patch against the accepted checkpoint, cumulative history and verification. Commit and advance only with authorization.
