# Go port evidence log

[Current status and next decision](README.md#where-we-are) · [Roadmap](PORT_PLAN.md#roadmap) · [Architecture](ARCHITECTURE.md)

C22 (`1a3e1845c`) is the accepted baseline for the architecture review.
The register records subsequent private proofs separately from integrated capabilities.
Historical “next” notes below the register describe the checkpoint at the time.

## Private review binding

Checkpoint `9c581a3d7` begins authenticated approval (Q5) from `d6e189ac3`.
Run `GOEXPERIMENT=jsonv2 GOWORK=off go test -count=1 ./issuer -run ^TestReviewBinding$` from `go-impl`.
[TestReviewBinding](issuer/review_binding_test.go)
checks PR 17 and Resource Access through the same issuer path (AR-01, AR-07).
Bob can review for Alice despite a different login hint. A second entitled
reviewer cannot submit Bob's decision. Changing the policy revision invalidates
the old decision even when both previews yield only `read`. Fresh disclosure
requires a fresh decision. Expiry and stale authentication fail independently.

Temporary overlays bypassing the review ID, terms comparison and declaration
identity respectively accepted an old decision, altered candidate and unrelated
rules. Uncached tests, vet and race passed across all three modules with JSON v2.
The private check neither consumes the request nor writes a Mission. AR-03
remains a prerequisite for trusted writes. Public integration, reference parity
and a field guide walkthrough remain open.

## External preview comparison

D05 step four against `77678328f`. The [standalone caller](examples/review/standalone_test.go)
and [retained caller](examples/review/retained/retained_test.go) each compare
[eight cases](examples/review/internal/previewtest/preview.go) with the unchanged
application and explicit expectations. PR 17 yields only `read`. Reordered paths
give no overlap. For either a missing lint requirement or a duplicate permission,
the application rejects the ceiling at intake and the kernel rejects it during derivation.
The retained Intent and proposal survive success and refusal unchanged.

Both callers passed without CGO. The standalone test dependency list excludes
issuer and SQLite. Temporary overlays returning the proposal from the application
or disabling kernel narrowing broke both comparisons. Replacing the retained
ceiling with the proposal broke only the retained comparison. Uncached tests,
race and vet passed across all three modules with Go 1.27 and JSON v2.

This covers a single review pair for AR-01 and AR-07. Broader transformation
and lifecycle coverage, reference parity and the guide walkthrough remain open.
The next step binds policy and declaration revisions during authenticated approval.

## Opt-in permission intersection

D05 step three against `90d591151`. [TestPermissionPreview](kernel/permission_preview_test.go)
keeps only `read` on PR 17. Changed paths or required checks give no overlap.
Cancellation, oversized entries and late rejection return no output.
TestRetainedPermissionPreview narrows document rights to `print` and preserves
the retained proposal. Use keyed PreviewConfig literals for the added field.

A temporary Go 1.27 module ran the public tests with CGO disabled and no issuer
or SQLite dependency. Disabling narrowing lost the match. Bypassing either
containment check separately broke the private proof. Uncached tests, race
and vet passed in all three modules with JSON v2. At this checkpoint the independent
comparison was still pending for AR-01 and AR-07. Approval, reference
parity and the guide walkthrough remain separate work.

## Opt-in exact preview

Local D05 work against `8750e6650`. [TestExactPreview](kernel/exact_preview_test.go)
and TestRetainedExactPreview preserve proposal bytes on reordered keys.
Changed arrays and optional fields do not match. Invalid siblings, mixed
types and excess pairs return no candidate. Before the fix, candidate CEL
exhaustion lost its budget error. The regression checks both error categories.
All three modules passed uncached tests, race and vet with Go 1.27 and JSON v2.
At this checkpoint custom intersection, approval and the walkthrough were open.

## Private permission intersection

Local D05 proof against `f914315fb` for AR-01 and AR-07. The same
[private rules](kernel/permission_pair.go) run through `pairHost.deriveTargets`
with two target and permission field pairs. [TestPermissionIntersection](kernel/permission_pair_test.go)
keeps only `read` for PR 17 and keeps `read, print` in proposal order for a
document. Exact mode retains the original entry on reordered keys and omits
the differing review pair. Invalid siblings and rejected candidates leave no output.

Two temporary Go overlays bypassed the containment calls in `kernel/pair.go`
individually. Skipping the proposal check leaked `annotate`. Skipping the
ceiling check leaked `comment`. Each failed the forced-output assertion.
With Go 1.27, `GOEXPERIMENT=jsonv2 GOWORK=off`, uncached tests, race and vet
passed in the main, SQLite and external review modules. Public custom preview
still returns `ErrDerivationUnsupported`. The external consumer still supplies
its own transform. Both remediation items remain open for integration.

## External review consumer

Local tests against `7478d8123` passed with race and vet in [the consumer](examples/review/go.mod).
Standalone tests passed without CGO. Two temporary overlays widened the result
against each input separately. Both failed closed. AR-01 and AR-07 remain open
for kernel integration. The [archive](examples/review/archive/archive_test.go)
simulates independent provenance and checks exact recovery, issuer, pin and stale writes.

## Configured archives

Local AR-03 work against `74c834ce5`. [TestConfiguredArchive](issuer/internal/archivetest/check.go)
checks mixed payment and review bytes, issuer and pin mismatches, missing
provenance and one winning revision in memory and across SQLite reopen.
Both modules passed uncached tests, race and vet with Go 1.27 and JSON v2.
Bypassing the pin comparison in a Go overlay failed the reopen assertion.

## Submission without persistence

Local repair against `7dd6d3cef`. [NewSubmissions](issuer/submission.go)
shares compiled rules with standalone validation. Each service owns a bounded
pending set. Existing issuer constructors retain their original retention policy.
[Tests](issuer/submissions_test.go) cover isolated IDs, matching previews,
policy refusal, expiry at both deadlines, cleanup and concurrent admission.
Before the guards, TestNoStore panicked in RecoverMission. Creation and
recovery now return ErrUnavailable without a store. Conditional writes
still return ErrConditionalUnsupported. Pending requests remain intact.

Both modules passed uncached tests, vet and race with Go 1.27 and JSON v2.
The issuer submission examples passed in a separate module with a local
replacement and no SQLite dependency. The field guide still needs a walkthrough
of bounded retention after the Go commit. No trusted archive or approval
behavior changed. AR-03 remains open.

## Public API discoverability

Local verification of the [first library repair](PORT_PLAN.md#library-repair-plan)
against `be7f728e0`. Ordinary `go doc ./kernel.SubmissionConfig` omitted
`Type`, `Schema` and `Policy` before the declaration split and shows all three
after it. Field order and runtime behavior are unchanged.

The direct example supplies the admitted targets and independent ceiling.
The issuer example retains the request and resolves targets by interaction ID.
Both previews leave authorization to a later decision. Refusals cover a CEL
denial, disjoint actions, an empty proposal at preview and a missing record.
Recovery preserves an expired record's bytes without checking live authority.

With Go 1.27.0, `GOEXPERIMENT=jsonv2 GOWORK=off`, both modules passed
`go test -count=1 ./...` and `go vet ./...`. Kernel and issuer passed
`go test -race -count=1 ./kernel ./issuer`. All five [examples](README.md#try-the-public-api)
also ran in a separate module with a local replacement for the Go port.
`go list -deps -test` there showed no issuer in the kernel examples and no
SQLite in either package. This checks consumer usability only. AR-03 and
AR-07 remain open.

## Candidate preview

Continue Go development on `go-port-reconciled`. The earlier 55 patches through
`4d3c8f2f0` match the replay through `c615935ef`. The remaining seven patches
through `519286257` contribute the [regional preview](DERIVATION_PLAN.md).

- D1/D2 (`4e3086650`, `70fe48525`) preflight both sets and charge the full
  product before filtering. The private review model uses repository targets.
  Its refusal of `pr` and `paths` leaves AR-07 open for retained review requests.
- D3 (`c41780f63`, `10e9bf7dc`, `5e3bff79e`) adds explicit previews to the
  compiled kernel and configured issuer. The issuer rechecks the retained
  Intent and returns detached results. The application checks task coverage.
  Private policy mapping and revision selection remain separate. A caller
  supplying a ceiling must establish its provenance and authorize disclosure.
- D4 (`70f9e421e`) and the donor notes (`519286257`) cover 13 regional
  comparisons. Eight ordered results match. Two disjoint cases map Go
  `ErrNoOverlap` to TS `invalid_authorization_details`. TS returns east for
  explicit exact matching, omission and an empty proposal. The Go preview
  refuses all three as unsupported. These differences are intentional within
  this API. The existing private derivation suite keeps its mapping cases.

## Reconciled checkpoint

- At M3 the donor `go-port-01n` was at `4d3c8f2f0ad36b4a6dedac74fc492ab3dfb0b8ec`.
  All 55 commits were replayed on `d6ba390c848e77091c9781eb44a5d47a00c62105`,
  ending at `c615935efeb286d75a44fbcc0a570b95df471636` on
  `go-port-reconciled`. At these checkpoints the Go trees and interop
  workflow blobs match. Earlier entries retain their original commit IDs.
- M3 ships on this branch through opt-in `NewWithSubmissions`, `Submit` and
  `Submission`. Request retention and detached readback are in-memory and
  issuer-scoped. The interaction ID carries no disclosure authority.
  Legacy construction and payment intake remain available. Discovery
  metadata and native derivation remain private. Trusted requester and Subject
  binding, approval, durable pending state and enforcement remain open.
- The planned checks at this checkpoint covered stored bytes, implied anchors,
  empty `success_criteria`, proposal presence and pair/set failure stages.
  Then use the existing two-region request with a separately trusted east-only
  ceiling in a private proof. Verify the exact candidate and both containment
  checks, report missing task coverage, and preserve the original pending bytes
  and commitments. West-only, wrong target, no overlap and failed evaluation
  need explicit assertions. See the [roadmap](PORT_PLAN.md#roadmap).

### Phase 4 plan verification

The [coverage plan](COVERAGE_PLAN.md) assigns all 130 behavior IDs, 39 donor
controls, F01–F19, U1–U7 and S00–S15. These counts measure planning coverage.
The eight [reconciliation decisions](PORT_PLAN.md#open-decisions) remain open.
With `GOEXPERIMENT=jsonv2 GOWORK=off GOFLAGS=-mod=readonly`, `go test -count=1 ./...`
and `go vet ./...` passed in both Go modules. The external
`TestRegionalSubmission` passed separately. Phase 4 changed documentation only.
The Phase 3 run covered 311 selected U tests, not the full TS suites.

### Phase 5.2 Intent and proposal presence

Q1, K01/A01/A07/K38. The [shared inputs](interop/intent-presence.json) run in
`TestIntentPresence`, `TestConfiguredSubmitIntentPresence` and both TS parsers.
Frozen TS and Go admit omission, `[]` and `["done"]` for `success_criteria`.
Current TS accepts omission alone (4453e9fae). All refuse null. Both pins
and Go agree on the four raw hashes, even for refused input. D01 remains open.

`TestStoredIntentPresence` preserves exact historical bytes including escaped
text. Dropping criteria while keeping their hash fails. Go requires recorded
Intent and authority hashes. Current TS resolves omitted anchors without
editing the record and refuses conflicts. Resolver success alone cannot
establish stored-record admission. AR-03 and AR-04 remain open.

`TestConfiguredSubmitProposalPresence` preserves omitted versus explicit empty
through detached reads. Zero bytes, null and malformed JSON yield no ID or
insertion. An empty array has a proposal hash but fails Go stored admission
even when correctly paired. No approval or mapping decision follows (D02).

Both Go modules passed uncached tests, race, vet and build with JSON v2.
`interop/check.sh d6ba390c8` reproduced both 30-case comparisons and the three
known configured differences. Isolated negative controls caught dropped
criteria, applying retirement at load and treating zero bytes as omission.

### Phase 5.3 Authority derivation

Q2, A02/K04/K05/K07/W14. [36 cases](interop/derivation.json) exercise the
two TS helpers and [private Go set host](kernel/derivation_interop_test.go).
Each TS run checks proposal parsing separately, including inputs refused at
intake. These expectations capture differences. D02 remains open.

| Case | Frozen TS | Current TS | Go private set |
|---|---|---|---|
| EUR 500 proposed against USD 500 on the same action | USD ceiling | invalid_authorization_details | No overlap |
| EUR 500 proposed against USD 500 and EUR 100.00 in either order | Both ceilings in order | Refuses the whole request | Keeps EUR 100.00 alone |
| USD 500 and EUR 500 proposed in either order against EUR 100.00 | EUR 100.00 twice | Refuses the whole request | Keeps EUR 100.00 once |
| Disjoint actions with conflicting currencies | Skips that pair | Skips that pair | Skips that pair |
| Omitted or empty proposal | Maps each targeted ceiling entry once | Same | Invalid input, no mapping mode |
| Empty ceiling | access_denied for mapping, invalid_authorization_details for a nonempty proposal | Same | Invalid input |
| Malformed decimal on a disjoint proposal sibling | Intake admits it and derivation skips that pair | Intake refuses it, direct derivation skips that pair | Rejects before intersection |

Both TS versions refuse unsupported constraint keys before filtering. Current
TS also refuses a relative URI on an unrelated sibling where frozen derivation
ignores it. Go checks the registered target and both complete inputs first.
A missing cap on one side preserves the other bound. Empty and absent
constraint objects yield no constraints in the tested unbounded pairs.

[Transform tests](interop/transforms.mts) distinguish full built-in narrowing
from undeclared canonical identity. Current TS retains a registered custom
entry with reordered keys and rejects changed account data. Frozen direct
calls rebuild the built-in shape even for synthetic custom inputs. This says
nothing about accepting those inputs at the parser. Go's private native
rules and test-only review proof remain separate from deployment selection.

Both Go modules passed uncached tests, race, vet and build with JSON v2.
`interop/check.sh d6ba390c8` preserved all previous comparisons. Temporary
Go overlays exposed changed currency refusal, bypassed proposal containment
and leaked partial output after a late failure. Existing TestResourceSet and
TestResourceSetCancellation still cover budget, failure and cancellation.
AR-01 and AR-07 remain open. No runtime policy changed.

### Phase 5.4 Intake and private derivation

D01 follows U. New wire and programmatic Intents reject any `success_criteria`.
TestIntentPresence and TestConfiguredSubmitIntentPresence cover admission.
TestStoredIntentPresence retains historical bytes and commitment checks.

D02 follows both pins. Omission and `[]` map each matching ceiling entry once.
Keep original submissions distinct. Missing policy fails. Empty policy refuses
mapping. Nonempty proposals never fall back to mapping. Native narrowing rejects
the whole result on conflicting currencies for overlapping resource and action
per U. Undeclared transforms require canonical identity. TestDerivationInterop
covers 36 cases. The private limit is 64 pairs for one target. Q3 and Q4 still
need the regional proof and trusted selection. No approval or execution is wired.

### Phase 5.5 Regional derivation

Q3 uses issuer readback and a separately supplied ceiling in TestRegionalDerivation.
East alone leaves west uncovered and vice versa. Distinct proposals can yield
the same candidate while their original bytes and recomputed anchors stay distinct.
Omission and `[]` both map. A nonempty proposal cannot fall back to mapping.
TestRegionalDerivationChecksBothBounds injects a widened second result against
each bound separately. Either failure discards all output. The test adapter
groups by Intent target order and limits aggregate pairing to 64 evaluations.
This proves coverage for the exact inspect fixture only. Policy selection,
revision binding, approval and execution remain open. No production API changed.

### Phase 5.6 Policy selection

Q4 uses a private host-supplied Subject, client and purpose key. Current TS supplies one deployment policy.
TestPolicyCatalogSelection checks the ID, version and local revision over the selection context, ordered ceiling,
type and transform configuration. Only the bounded Resource Access rules can opt into native narrowing.
TestPolicyCatalogAggregateBudget enforces 64 pairs across targets. TestPolicyReviewSubmissionDerivation
carries PR and ordered paths through CEL admission and canonical identity derivation (AR-07).
This proof excludes authentication, deployment loading, qualified domains, model artifact pins and approval.
Q5 must recheck revisions before committing any decision.

## Architecture remediation register

The [decisions of record](ARCHITECTURE.md#decisions-of-record) originally put
AR-02 immediately after the AR-01/07 private proof. The M3 opt-in path meets
the configured submission need for the next private derivation proof. AR-02
and AR-04 still gate any legacy intake cutover. AR-03 gates trusted creation,
recovery and CAS. AR-05/06 retain the withdrawn experiment records.

Stop at an unmet deadline. To close, retain the ID here and cite the accepted
checkpoint, changed paths, named tests, commands/results and a negative control
that fails at the intended assertion without the repair. Run `go test -count=1 ./...`
in each affected module under the [patch gates](PORT_PLAN.md#patch-and-learning-gates).
A trace, fake, green experiment or planned test is not closure.

- **AR-01 | Open, private proof.** Native Go implements the supported
  standard resource semantics. Deployment decisions remain boolean CEL;
  the earlier CEL transform experiment is not the selected design.
  Strictly validate the result against its own contract. Assert
  [exact candidate and commitments](ARCHITECTURE.md#learning-sequence-and-integration-gates)
  for both cap orderings; independently reject widening against either input.
  Distinguish no overlap, missing transform, malformed output, cancellation and
  budget failure: no authority or fallback. A safe standalone private subset
  may land with full validation and refusal tests, explicitly rejecting all
  unsupported semantics. It does not close AR-01.
  - **AR-01N | Native pair design accepted.** `kernel/pair.go` and `kernel/resource_pair.go`
    prove one bounded literal pair with separate proposal and ceiling checks.
    `TestResourcePair` asserts exact ordered intersection: a proper subset can
    silently omit permitted actions. Repository actions reuse the same rules
    with different data only. See AR-07 below for the distinct-type proof.
    Passed: `go -C go-impl test -count=1 ./kernel -run ResourcePair`.
  - **Private set derivation | Reviewed proof.** `kernel/pair.go:98`
    validates both nonempty sets before matching, preserves ordered fragments
    and duplicates, and discards all output on failure or cancellation. One
    Intent target, literal actions, at most 64 pairs. No issuer wiring or mapping.
    `TestResourceSet` and `TestResourceSetCancellation` passed with `go test -race -count=1 ./...` and `go vet ./...`.
  - **Private monetary bounds | Reviewed proof.** `kernel/resource_pair.go`
    takes the exact smaller cap, retaining proposal text on ties. Incompatible
    currencies originally skipped a pair (superseded by Phase 5.4). `TestResourceAmounts` covers malformed
    siblings, precision, mixed ceilings and dropped or widened bounds. Race
    suite and vet passed. No issuer wiring or frozen-reference parity claim.
  - **Private scoped string sets | Bounded proof.** One trusted resource/action/key
    per host uses the same rules for billing `pay`/`vendors` and infrastructure
    `inspect`/`regions`. `TestResourcePairStringSet*` covers ordered narrowing,
    whole-set refusal, independent containment, and separate EUR100 Acme and
    EUR300 Globex ceilings. Focused kernel tests passed. No issuer wiring,
    public API change, or AR-01/AR-07 closure.
  - **Private commitment evidence.** `TestResourceSetCommitments` checks both
    Acme USD 100/500 orderings. Distinct proposal commitments yield the same
    USD 100 candidate commitment. Neither input changes. No approval is implied.
- **AR-02 | Open, first repair after AR-01.** C19 `287e94aa2` hardwires
  `issuer/pending.go` to public `ValidatePaymentProposal` in `kernel/payment_proposal.go`
  with rewritten CEL source. Replace that dependency with deployment-selected
  submission artifacts, not stored-role validation or another domain parser.
  Through `admitPending`, retain both models' original bytes against real Intent
  targets; reject unknown types, wrong targets, invalid siblings and payment
  amount/action conflicts without insertion. Keep omission distinct from `[]`,
  mutation and duplicate-ID tests. Account for the public helper under AR-04.
  - **AR-02A | Private proof.** `kernel/submission.go` pins the host-selected
    target member and checks exact Intent membership after CEL. Resource Access
    must use `resource`. The local payment fixture limits cap text, supported
    actions, duplicates and vendor lists; it is not a frozen parity contract.
    `payment-intake.cel` is unchanged. `TestSubmissionPayment`,
    `TestSubmissionInfrastructure` and `TestSubmissionConfigurationAndPin`
    pass in the focused kernel/issuer run. Skipping siblings or bypassing native
    membership failed the respective controls in a disposable copy. No issuer
    wiring or review-model integration.
  - **AR-02B | Private review proof.** `TestSubmissionReview` selects `repo`
    with the review entry schema and existing CEL. Mixed inputs pass in
    both orders without byte changes. Focused kernel/issuer and full module
    tests passed. Removing review registration in a disposable copy made the
    valid review fail as unsupported. No issuer wiring or cutover.
  - **M3 C1 | Private submission.** The v2 submission pin binds a standalone
    entry schema and a contextual CEL predicate. `TestSubmissionEntrySchema`
    and `TestSubmissionInterop` exercise local references, schema refusals
    with permissive CEL and independent predicate denials. The 25 shared
    cases retain the three known current TS differences.
  - **M3 C2 | Private targets.** The v3 submission pin covers definition
    checks before native membership. Both a configured target and any
    literal resource must match Intent targets. `TestSubmissionReview`
    adds a dataset by configuration. The 30 interop cases check TS error
    codes and configured Go refusals. Current TS and configured payment
    reject an entry's own `target_resources` before membership. Frozen TS
    ignores that field. No legacy helper or issuer switch (AR-02/04).
  - **M3 C3 | Private construction.** The configured host requires Resource
    Access restrictions and compiles decision-only additions into one owned
    snapshot. Its closed exact-match subset supports actions, amounts, vendors,
    action approval and basic delegation. Prefixes, other constraints and
    unimplemented members fail closed. The Go-only regions experiment runs
    separately. TestSubmissionConstruction checks concurrent reuse, caller
    mutation and failed builds. Current TS registration checks cover additional,
    empty, reserved and transforming types. Frozen TS has no registration hook.
    No public constructor or issuer switch (AR-02/04/07).
  - **M3 C4 | Private discovery.** Supported keys and detached metadata
    come from the compiled admission models. Resource Access publishes its
    built-in subset. Deployment restrictions stay private. Additional types
    publish their standalone schemas. No CEL, transformation declarations,
    HTTP endpoint or issuer change. TestSubmissionMetadata and the shared
    interop cases check mutation isolation and structure versus admission.
- **AR-03 | Open, before any new trusted consumer of creation, recovery or CAS.**
  C11 `kernel/record_snapshot.go`
  parses and unmarshals with payment defaults. C15 `issuer/issuer.go` accepts
  a caller snapshot on create and defaults on recovery; C16 `issuer/conditional.go`
  defaults on the CAS successor. Test issuer-owned configuration and provenance
  across create, restart/recovery and CAS (expected and successor). Round-trip
  both models through alternate storage and SQLite; preserve indexes, exact bytes
  except state/version and one-winner races. Refuse wrong issuer, incompatible
  pins and untrusted imports even with valid hashes, without trusted results or
  writes. Keep storage opaque; local revalidation alone cannot prove origin.
- **AR-04 | Open, before switching or removing each boundary.** C10b payment
  projections in `kernel/{authority,mission}.go` (`ResourceAccess`, grant and
  proposal DTOs) and C10d defaults in `kernel/{record_payment,record_admission}.go`
  are compatibility surfaces, not generic dependencies. Inventory callers, agree
  migration and demonstrate compatibility and parity with executed frozen
  `0788b4dc` comparisons per boundary, approved differences and retained Go
  refusals, raw/JCS goldens, numeric and budget edges including the deprecated
  whole-record gate. Preserve the [cutover ledger](#payment-cutover-ledger-artifacts-are-the-default).
  - **M3 D1 through D3b | Opt-in submission complete locally.** `NewWithSubmissions`,
    `Submit` and `Submission` retain pending requests in memory, not approved authority.
    `TestConfiguredPending` covers mixed payment and review. `TestRegionalSubmission`
    covers public readback of east and west. The M3 hold was retired for this
    opt-in path only. Legacy constructor and payment helper remain unchanged.
  - **Submission comparison, AR-02/04/07.** `interop/check.sh` and
    `TestSubmissionInterop` check 30 present proposals against frozen TS and
    d6ba390c8 (also fetched main). Three configured payment differences remain
    visible in the [submission cases](interop/submissions.json). Omission is
    tested separately by `TestPendingProposalOmissionIsNotAnEmptyArray`.
    In disposable copies removing the action schema rule let a write pass,
    and allowing all tenants let an unauthorized tenant pass. Both failed the
    expected subtests. Supplying 85a5ed2d2 as current TS failed the tenant and
    decimal cases. No issuer switch, compatibility approval or gate closure.
- **AR-05 | Withdrawn, untracked C23a.** Exclude `kernel/payment_ceiling*.go`
  from acceptance. Before loading ceilings, test configured policy admission
  without `ParsePaymentCeiling`, typed projection or passing the entry's own
  resource as a synthetic intake target. Preserve decimal text and reject the
  whole set for a malformed unrelated sibling before filtering. Resolve [open
  semantics](ARCHITECTURE.md#decisions-still-needed) before asserting parity.
- **AR-06 | Withdrawn, parked C23b.** Do not restore `../notes/go-port-c23b-wip/issuer/`
  `payment_derivation.go` or the snapshot's `paymentCeiling` field. Go payment
  intersection bypasses artifact ownership. At derivation and issuer integration,
  adapt `payment_derivation_test.go` cases for exact decimal clamps, action/vendor
  narrowing, retained $100 versus $200, denial, stale and wrong interaction.
  Verify neither implementation enters the accepted diff. Mapping and currency
  cases are questions, not precedents.
- **AR-07 | Open, permanent regression.** Extend C10d `kernel/record_admission_test.go`
  (`TestConfiguredRecordAdmission` proves only stored roles). For each operation,
  identify a working payment baseline by commit or reproducible patch and record
  its passing suite. Show the inspectable `code_review` delta in the same patch
  or the immediately following separately scoped proof, with no intervening
  production expansion. A distinct type may add private native rules alongside
  artifacts, registration and tests. Keep shared Mission orchestration, the
  first implementation and its tests unchanged. Do not hide domain logic in
  host or test callbacks, registration code or adapter branches.
  Run both models through the same real path. Require exact successes and refusals,
  including refusal with the second registration absent and with a missing operation.
  Rerun the first suite unchanged and green. Keep both in the normal suite across
  stored roles, transformation, containment, intake, persistence, classification,
  projection, matching and enforcement as supported. Record gaps. Require this
  proof before integration or generic claims and repeat it for every extension.
  - **Private derivation and containment proof.** Baseline `0f33149c5` passed
    the focused resource tests. `kernel/review_pair_fixture_test.go` defines
    illustrative `code_review` rules only for tests. The production host and
    Resource Access implementation are unchanged. `TestReviewPair*`
    covers both operand orders, exact candidate and singleton commitment,
    fail-closed set derivation, and independent containment. Focused review and
    resource tests passed (`-run 'ReviewPair|Resource(Pair|Set|Amounts)'`).
    No issuer integration, stored-role changes, parity claim, or AR-07 closure.

## C23a experiment: validate configured payment ceilings (not accepted)

Withdrawn (AR-05). Keep the regression that a malformed unrelated entry
invalidates the entire ceiling. Do not revive the payment parser or infer
empty-ceiling semantics from it. The experiment was never committed.
For the original trace, differences and control results, see
`git show d3753a2a4:go-impl/PROGRESS.md` under C23a.

## C22 requested approver authentication

- **Baseline:** `c1823a895`; fetched `origin/main` at `4e142e2a2` (no `go-impl` tree). No TS repin.
- **Frozen `0788b4dc` trace:** `src/services/authorization-server/src/adapters/provider.ts:2940-2974,3047-3075` checks the authenticated approver, not the subject, after entitlement and approval and before derivation. It splits `acr_values` on ASCII spaces, ignores empty entries, and accepts any exact match when the list is nonempty. With `max_age` absent, an exact `login` token in `prompt` acts like `max_age=0`, including the provider's normalized literal zero. A present `max_age` takes precedence. The helper converts it with JS `Number`, rejects non-finite age or missing achieved time, and refuses when the floored decision epoch second minus achieved `auth_time` exceeds the limit; equality passes. Refusal exits with `access_denied`. `adapters/approval-resolution.ts:6-14` and `provider.ts:1770-1794` establish the trusted context and reject future authentication. `src/services/authorization-server/test/rar-carriage.test.ts:625-782` covers same and split principals, stale zero, unsupported ACR, and non-carriage of achieved context in the token.
- **Delivered:** C22 checks the request retained by value with the interaction against only the authenticated resolution's ACR and authentication time, using an explicit trusted decision clock in Unix seconds. No request-body substitute is accepted. On Alice's retained $100 Acme request, entitled Bob with matching `mfa` still fails when his authentication is 10 minutes old and `max_age=300`, even if Alice authenticated just then. Bob at exactly five minutes passes these prerequisites only. Missing achieved time is rejected at credential resolution; empty, malformed, negative, fractional, and out-of-range `max_age` fail closed at the gate. Go accepts unsigned decimal seconds through `2^53 - 1`, not JS coercions. Credential resolution rejects future authentication. The decision-time check repeats that comparison only when an age or fresh-login requirement applies. Omitting a requirement adds no constraint and does not bypass C20 authentication.
- **Verification:** Go 1.27.0, `GOWORK=off`, `GOEXPERIMENT=jsonv2`, readonly modules. Both Go modules passed two shuffled test runs, vet, a fresh shuffled race run, and build. Focused tests cover retention and override refusal, Bob versus Alice, exact ACR alternatives, inclusive age boundaries, literal and normalized zero, prompt precedence, malformed ages, and clock regression. Frozen TS was traced, not run.
- **Limits and next:** private headless path only; no browser reauthentication, OIDC transport/parser, new deployment authentication policy, or authority derivation. Next, trace and size effective authority derivation from the retained proposal and trusted ceilings, then the distinct-approver write check over the derived set. Mission creation and interaction completion/replay remain separate.

## C21 subject entitlement

- **Baseline:** `370f1d1c7`; fetched `origin/main` at `4e142e2a2` (no `go-impl` tree). No TS repin.
- **Frozen `0788b4dc` trace:** `src/services/authorization-server/src/adapters/provider.ts:3031-3046` selects the subject from the retained `login_hint` or the authenticated approver, requires a known subject and a directional relationship for a different subject, and stops on denial. `src/services/authorization-server/src/index.ts:898-899` builds those policy sets from issuer configuration. Go preserves the existing C20 denial check before applying entitlement.
- **Delivered:** the issuer retains the optional hint by value with the immutable pending request. Omission defaults to the C20 approver; an explicit empty hint is refused. A hint nominates a subject, not an identity or entitlement. The subject must be known to issuer policy. Bob needs an explicit Bob-to-Alice relationship to pass for Alice on the retained $100 Acme request; missing or reverse relationships and unknown subjects fail closed. A known Bob can pass the subject gate for himself without authorizing the payment. An authenticated denial cannot pass, even with entitlement.
- **Verification:** Go 1.27.0 with `GOWORK=off`, `GOEXPERIMENT=jsonv2` and readonly modules: both Go modules passed two shuffled test runs, vet, fresh shuffled race tests and build. Focused tests cover hint ownership, decision-body injection, issuer and interaction binding, policy direction, omitted versus empty hints, and denial. Frozen TS was traced, not run.
- **Still open:** requested authentication strength and freshness, effective authority derivation, write governance over the derived set, and Mission creation. No public endpoint, policy engine, storage or token changes.

## C20 authenticate a decision for the retained interaction

- **Baseline:** `287e94aa2`; fetched `origin/main` at `4e142e2a2` (no `go-impl` tree). No TS repin.
- **Frozen `0788b4dc` trace:** `src/services/authorization-server/src/adapters/approval-resolution.ts:3-15` defines the approval scope and achieved context. `provider.ts:1770-1794,2976-3037,3047-3075` resolves the independently registered headless credential, compares the route UID to the provider's interaction, and separately applies subject entitlement and requested authentication context. `src/demo/test/approval-resolution-identity.test.ts:43-73,89-128` covers agent exclusion, identity injection, scope, authentication context, entitlement and default-off behavior.
- **Delivered:** issuer-private headless resolution is off unless a trusted credential registry is installed before use. An independently provisioned high-entropy service token must match a SHA-256 verifier whose registration carries `mission_approval` and valid achieved identity, ACR and authentication time. No raw token is retained or logged. The decision-only JSON is bounded and rejects extra members, including submitted Bob, even with a valid credential. The trusted active interaction ID must equal the requested ID and name a C19 retained request. The result is bound to that issuer instance and interaction; it cannot carry the $100 Acme approval to the $200 request. A credential can authenticate `deny`, which cannot satisfy the explicit-approval prerequisite. `approve` satisfies only that prerequisite.
- **Limits:** this is the headless alternative only, with stricter decision-body parsing and local size bounds, not HTTP or full reference parity. No browser, login, token or session service, credential issuance or rotation, or new backend. The service credential is not interaction-specific; binding applies to each resolved decision. A future transport must establish the trusted active interaction independently of the requested ID and keep the service credential out of agent hands. No subject entitlement, requested ACR or freshness enforcement, authority derivation, Mission creation, or completion/expiry/replay consumption.
- **Verification:** Go 1.27.0, readonly modules, `GOWORK=off`, `GOEXPERIMENT=jsonv2`: parent and SQLite adapter passed two shuffled test runs, vet, fresh shuffled race tests and build. Disposable overlays that removed scope, target, issuer-instance or explicit-approve checks each failed the intended assertion. The checkout's separate TS typecheck and lint passed; its suite failed on unchanged TS, including an isolated child fixture with `expires_at is already past`. No frozen TS execution, staging, commit or push.
- **Next, not started:** trace and size authorization over the resolved approver and a trusted Subject, including subject entitlement and distinct approver requirements for writes. Track requested ACR/freshness, evidence, ceiling derivation, and interaction completion/replay as separate boundaries.
- **Explain back:** why does a scoped credential prove who said "approve" but not whether that approver may authorize this Acme payment?

## C19 immutable pending payment request

- **Baseline:** `7f6b50221`; fetched `origin/main` at `4e142e2a2` (no `go-impl` tree). No TS repin.
- **Frozen `0788b4dc` trace:** under `src/services/authorization-server/src/`, `kernel/intent.ts:261-369,555-635` bounds and validates the closed Submission envelope and separate `authorization_details`, including resource containment and amount-bearing rules. `adapters/provider.ts:763-804` checks the pushed parameters; `:1683-1719` reads them for rendering. `:1770-1794,2976-3037` resolves the approver independently, checks the interaction UID, and reads the same immutable pushed parameters at decision. `:3078-3131` derives and checks the authority before record creation. C19 implements the retained-request boundary, not those downstream checks.
- **Delivered:** issuer-private insert-once binding of a trusted interaction ID to owned inner Intent and separate proposal bytes. Admission reuses the semantic Intent parser, payment proposal schema and payment intake CEL. The $100 Acme view survives caller buffer and view mutation; a $200 proposal cannot overwrite it. A matching C18 resolution retrieves only the retained request; it fails for a different interaction even if that interaction carries identical input.
- **Limits:** payment model only. Any presented evidence is refused; evidence verification and required-type policy are not implemented. An omitted proposal and an explicit empty array stay distinct; neither grants authority. Existing closed amount schema and Go contextual size/depth limits apply, not a claim of frozen TS runtime parity. No HTTP/PAR adapter, authenticator, entitlement, ceiling derivation, record creation, or token issuance. The private in-memory binding has no completion, replay consumption, expiry or persistence; trusted interaction machinery must assign non-recycled IDs. Deferred lifecycle obligations listed under C18 remain open.
- **Verification:** Go 1.27.0 with `GOWORK=off`, `GOEXPERIMENT=jsonv2` and readonly modules. Both Go modules passed two shuffled test runs, vet, shuffled race tests and build. Parent `go mod verify` passed; SQLite retains the known missing ziphash for the locally replaced parent (`../..`). A temporary C18 bypass caused both cross-interaction assertions to fail; restored code passed. No TS execution, staging, commit or push.
- **Next, not started:** trace and size the independent approver authentication and interaction-binding surface. Keep evidence verification, entitlement and authority derivation, and completion/replay separately scoped. Do not accept an approval resolution constructed from requester assertions.
- **Explain back:** why does an identical request under a fresh interaction ID still need its own resolution?

## C18 a payment proposal is not approval

- **Baseline:** `9731d4b51`; fetched `origin/main` at `4e142e2a2` (no `go-impl`). C18 is the first slice of `PORT_PLAN.md:116`; no TS repin.
- **Frozen `0788b4dc` trace:** `src/demo/test/approval-resolution-identity.test.ts:43-93,111-115` separates agent credentials from approver authentication and uses `payments:payment.execute`, vendor `acme`, and `100.00 USD` for a write-bearing refusal. `src/config/topology.json:1-9` supplies the example resource and issuer. In `src/services/authorization-server/src/adapters/provider.ts:763-804,1770-1794,2976-3045,3047-3131`, PAR carries Intent and RAR separately; the decision route resolves identity independently and re-reads the immutable interaction. Denial stops; approval still requires authentication context, subject entitlement and distinct authorized approver for writes. `src/services/authorization-server/src/kernel/kernel.ts:656-738` derives and checks the authority and source before constructing the direct approved record and its distinct hashes.
- **Delivered:** `issuer/approval.go` checks a private post-authentication prerequisite: explicit approve, resolved approver, and exact pending interaction match. `issuer/approval_test.go` verifies concrete Intent and Acme proposal hash goldens; an amended cap has a valid recomputed hash, and a resolution for one fixture interaction ID is rejected for a different ID. Binding each ID to an immutable proposal is not implemented. Test resolutions illustrate trusted adapter output; no authenticator or production caller exists.
- **Verification:** Go 1.27.0, `GOWORK=off`, `GOEXPERIMENT=jsonv2`, and readonly modules: parent and SQLite adapter passed two shuffled test runs, vet, build and fresh shuffled race tests. A disposable always-refuse overlay failed the matching-approval test as expected; the actual code passed. No staging, commits or GitHub writes.
- **Limits:** no PAR/RAR intake or approval surface, pending-interaction implementation, source/ceiling derivation, record creation, replay handling or token issuance. A matching resolution alone is not full approval authorization, and snapshot persistence still only checks admitted bytes. No claim of TS execution or parity.
- **Deferred lifecycle obligations:** authenticate and authorize operations; project changes to descendants and commit lifecycle events, outbox and terminal tombstones atomically with state/version changes; publish after commit, with retry/replay and retention/nonreuse obligations still open (see `issuer/README.md:53-78`). C17 only composes expiry and local CAS.
- **Next, not started:** trace and size submission-envelope admission and proposal carriage into a server-owned immutable pending context. Keep evidence verification and a real independent approval surface separately scoped; do not wire the C18 check to caller assertions.
- **Explain back:** why can a requester replace the proposal and its hash but not establish approval for the replacement interaction?

## C17 expiry before operation

- **Baseline:** `go-port-clean` at `6f8e90cbf`; fetched `origin/main` at `4e142e2a2` (no `go-impl` tree). Rechecked frozen `0788b4dc` `kernel.ts:1211-1222,1822-1830,2123-2171` and `types.ts:95-103`. Current main uses a different termination model and is not the port reference. Reran the committed C16 issuer and SQLite tests before adding C17 tests.
- **Delivered:** issuer-internal composition reuses the C13/C14 pure decisions and C16 exact-byte CAS. It recovers an admitted snapshot, compares its record deadline against explicit time at millisecond precision, and commits expiry before deciding the operation. A due `suspended/7` becomes `expired/8` before resume is refused; a repeated refusal after reopen leaves `expired/8`. Stale and storage errors propagate with no result, retry or expiry claim.
- **Evidence:** a real SQLite file survives close/reopen with exact authority and approval bytes and approval-key uniqueness. A failing SQLite UPDATE leaves the original bytes. An alternate store verifies pre-deadline resume, a no-op, expiry, an intervening revocation winning the CAS, and propagation of storage and deadline failures.
- **Verification:** Go 1.27.0 with `GOEXPERIMENT=jsonv2` and `GOWORK=off`: both modules passed two shuffled runs, vet, fresh race tests and build. Parent tests/build also passed with CGO disabled; the parent dependency graph is driver-free. Parent `go mod verify` passed. In SQLite, `go mod verify` retains the baseline missing ziphash for the parent `v0.0.0` replaced by `../..`; tests and builds used that local checkout in readonly mode. No staging, commits or pushes.
- **Scope:** no public lifecycle API, authorization, descendant projection, event or tombstone writes, or service. No change to store contracts, schema or dependencies.

## C16 conditional persistence

- **Baseline:** `go-port-clean` at `3bd8333ac`; fetched `origin/main` at `4bef9863c`. Origin has no issuer tree or C16 plan; the approved local `notes/go-port-c16-plan.md` is the implementation input. Frozen trace and transaction boundaries are recorded in `issuer/README.md`.
- **Delivered:** optional `ConditionalStore`, unchanged C15 `Store`, and issuer-owned `CompareAndSwapState` successor construction. Exact-BLOB CAS binds state/version and all authority bytes, refusing even a valid same-version forged authority snapshot. Only state/version tokens change; all other bytes and both indexes survive. SQLite retains the C15 schema and distinguishes stale/missing under one writer transaction. No public lifecycle operation, expiry composition, projection, event or tombstone writes/publication.
- **Evidence:** active/7 winner becomes revoked/8, stale suspension fails, two independent SQLite handles race with one winner, and reopening recovers exact bytes. Tests cover forged authority with recomputed commitments, independent state/version/byte mismatches, failed-update rollback, missing/closed/canceled storage, non-SQLite conditional storage, legacy Store compatibility, invalid input and unincrementable versions.
- **Verification:** Go 1.27.0 with `GOEXPERIMENT=jsonv2`: both modules passed two shuffled test runs, vet, fresh race tests and builds. Parent issuer also passed CGO-disabled tests/build; its dependency graph contains no SQLite driver. Formatting and whitespace checks passed. No commit, staging or GitHub writes.
- **Caveats:** exact-byte matching intentionally rejects semantically equivalent reserialization. Versions at or above 2^53 - 1 are refused by this writer, without narrowing C15 admission. The trusted persistence primitive does not enforce lifecycle legality, authorization, expiry, descendant or event transaction guarantees. SQLite still requires CGO, a trusted dedicated file and the existing schema; no service-wide retry or authentication claim.

## C15 issuer create and recovery

- **Baseline:** `go-port-clean` at `8d4e26a00`; fetched `origin/main` at `d5b598815` (no `go-impl` tree). Traced the frozen creation and lookup paths at `0788b4dc` `kernel.ts:774,991`.
- **Delivered (C15 redo):** `issuer` lives in the parent module, with a consumer-owned two-method `Store` interface and `New(store)`. Admission, exact snapshot bytes, recovery validation and both index consistency checks stay in issuer. Optional nested module `issuer/sqlite` depends on the parent and owns Open/Close, atomic insertion, independent SQLite key constraints, lookup, context handling and storage error classification. Duplicates do not overwrite or replay approval. Parent dependencies and kernel code are unchanged.
- **Scope:** file-local persistence only. Approval, liveness, version CAS, expiry writes, and a multiwriter service remain outside this slice.
- **Verification:** both modules passed two fresh shuffled test runs, vet, a fresh shuffled race run, and build on Go 1.27.0 with `GOEXPERIMENT=jsonv2`. Parent issuer also passed tests and build with `CGO_ENABLED=0`; parent package and module graphs contain no SQLite driver or adapter dependency. An alternative test store proves issuer-owned admission, recovery, byte ownership, index checks and error propagation. SQLite integration retains separate-process restart, independent conflicts, invalid stored bytes and key mismatches, and covers canceled/closed operations. Formatting and whitespace checks passed. Extra `go mod verify` in the adapter reported a missing ziphash for the locally replaced parent `v0.0.0`; `go list -m -json` confirms it resolves to `../..`, not a downloaded module.

## C14 pure expiry decision

- **Baseline:** `go-port-clean` at `057689108`; fetched `origin/main` at `d5b598815` (no `go-impl` tree). Frozen reference: `0788b4dc` `kernel.ts:1822`.
- **Delivered:** only active and suspended expire when the effective record deadline is due at Unix millisecond precision. Tests cover before, equality, after, one nanosecond before in the same millisecond, unchanged terminal and unknown states, and refusal to resume after expiry. No parsing, clock access, `Fresh` change, or write.
- **Persistence preflight (complete, implementation pending):** frozen `kernel.ts:1211-1222,1822-1830,2123-2171` commits a due expiry before refusing the requested operation. A successful state change matches ID, prior state and version and increments version once. Same-target operation no-ops do not write. Missing rows, stale writes, rollback and post-commit publication failures are distinct.
- **Proposed next step (for review): separate snapshot ownership from issuer persistence.** The kernel already validates and owns original bytes (`kernel/record_snapshot.go:19-36`). Reuse `MarshalJSON` and `ParseMissionSnapshot`; do not add a serializer, database dependency, or generic `Store` to the kernel. A valid snapshot is not necessarily the current revision.
- **First issuer integration, when there is a caller:** trace mission creation and lookup from frozen `kernel.ts:774,991`. Derive mission and approval-event IDs from the admitted record. Creation must reject either duplicate without overwriting the original; lookup after restart must recover the exact bytes and revalidate them. Missing, corrupt, and unavailable records are distinct outcomes. Choose storage and its API in the issuer, not as a prerequisite for using the library.
- **Later issuer acceptance case:** two requests read version 7. If one commits revocation at version 8, the other's write conditioned on the old ID, state, and version must fail without overwriting it. For a due suspended mission, a refused resume must leave expiry committed exactly once, including after restart. These are service requirements, not serialization tests or capabilities claimed by C14.
- **Verification:** Go 1.27.0 with `GOEXPERIMENT=jsonv2`: two fresh shuffled test runs, vet, fresh race tests, and build passed. Formatting and whitespace checks passed.

## C13 pure lifecycle operation decision

- **Preflight:** `go-port-clean` at `0a42912b8`; fetched `origin/main` at `d5b598815` (no `go-impl` tree). Checked frozen `0788b4dc` `types.ts` and `kernel.ts` for lifecycle, version, lineage generation and expiry.
- **Delivered:** private decision over an already expiry-checked state. The independent matrix covers 6 changes, 3 no-ops and 19 conflicts; empty and unknown inputs fail closed with no next state.
- **Reference boundaries:** expiry is persisted before deciding the operation,
  even if it is refused. Changes increment version under state/version CAS.
  An operation no-op does not write; a metadata revision can write and advance
  version without a state change. Lineage generation tracks child depth, not version.
- **Next (not started):** pure deadline decision using reference millisecond
  precision; only active and suspended expire, including at equality. Keep clock
  access and persistence separate.
- **Verification:** with `GOEXPERIMENT=jsonv2`, two fresh shuffled runs, vet,
  fresh race tests and build passed. Formatting and whitespace checks passed.

## C12 Mission identifier generation

- **Baseline:** `go-port-clean` at `f071b74bc`; fetched `origin/main` at `d5b598815` (no `go-impl` tree). Inspected frozen `0788b4dc` `mission-id.ts`.
- **Reviewed plan and scope:** expose only `kernel.NewMissionID() string`. Draw 18 private bytes with `crypto/rand.Read` and emit `msn_` plus unpadded base64url. Leave existing ID validation untouched. No new callers, storage, entropy injection API or durable nonreuse guarantee.
- **Evidence:** the module's Go 1.27.0 toolchain provides `testing/cryptotest.SetGlobalRandom`. One serial test replays the same seeded `crypto/rand` stream against an independent 18-byte draw. No probabilistic collision test or dependency change.
- **Verification:** with `GOEXPERIMENT=jsonv2`, two fresh shuffled runs, vet, fresh race tests and build passed. Formatting and whitespace checks passed. Working tree only; no index changes.
- **Next (not started):** preflight lifecycle transitions, generation/version rules and expiry against the frozen reference. Inventory the rules and refusal cases and size the next slice before implementation. Keep persistence and durable nonreuse separate.

## C11 owned record snapshots

- **Baseline:** `go-port-clean` at `b8247b76f`; fetched `origin/main` at `d5b598815` (no `go-impl` tree). Reviewed frozen `0788b4dc` `kernel.ts` insert/get and `kernel.test.ts` direct-basis and approved-context round trips. The donor `3b3fd36db` was a checklist only.
- **Delivered:** `MissionSnapshot` copies input before the complete default payment validator and retains the exact bytes it validated. `MarshalJSON` returns a copy; `DecodeView` decodes a detached projection, with `jsontext.Value` available for raw entries. Neither path reserializes through the payment DTO.
- **Replacement:** call `UnmarshalJSON` directly to validate the entire candidate before assigning. On refusal it leaves the previous snapshot intact. JSON v2 may report an outer error after calling the hook, so decode enclosing JSON into a temporary before assigning. The zero value cannot be read or serialized.
- **Evidence:** tests cover exact bytes and tokens in both roles, input/output/view mutation, historical records, malformed and trailing input, commitment mismatch, real schema/CEL refusals, and successful replacement without changing a prior value copy. No TS execution, approval authentication, liveness, concurrency guarantee, store or lifecycle implementation.
- **Verification:** Go 1.27.0 with `GOEXPERIMENT=jsonv2`: two fresh shuffled runs, vet, fresh race tests, build, formatting and whitespace checks passed. Working tree only; no index changes.

## Payment cutover ledger (artifacts are the default)

`validateRecordJSON` reuses a validator compiled by `NewPaymentRecordValidator`.
After envelope and commitment checks, each contextual entry must pass its stored
role's schema and CEL policy. There is no typed fallback or second policy gate.
The public DTO is unchanged. The deprecated gate constructor checks cancellation,
then rejects whole records over 65,536 bytes before parsing. All other validation
is delegated to the same stored-record validator. The default has only the
per-contextual-entry byte limit.
The comparisons below are evidence from before the switch, not a claim of full
reference parity. Validate deployed original bytes under the intended budget.

Cutover verification on the working tree based on `b5bad2eb5`: 145 full-record
subtests and 25 stored-proposal subtests passed, including the separate intake
policy denials. Go 1.26.5 with `GOEXPERIMENT=jsonv2` passed two fresh shuffled
suite runs, vet, a fresh race run, build, gofmt and diff checks. The embedded
schema and CEL sources did not change; the frozen TS comparison was not rerun.

| Cutover item | Decision and evidence |
|---|---|
| 1. Stored-proposal behavior | VERIFIED: separate embedded stored schema/CEL and production host configuration preserve proposal role semantics. The prior 113 comparisons passed: 98 agree, 15 narrower, 0 broader, with two additional schema-valid intake policy denials. Full shuffled tests twice, vet, fresh race, build and diffcheck passed after the intake identity fix. No verification authorization blocker remains. |
| 2. Recorded-grant behavior | SHIPPED: approval boolean, terminal selector/duplicate validation, delegation/child integer controls and closed, named matchers, required closed bindings, canonical source/catalog digests, action membership and per-entry action/tool pair uniqueness. Production assets and duplicated testdata agree. Existing narrower control cases become agreements; remaining differences are item 3, not wholesale unsupported controls. Source authentication, actor matching and enforcement are not record-validation claims. |
| 3. Operator decisions on limits | Approved: stored proposal delegation depths must be exact integers in range. Keep the three schema refusals in `kernel/record_payment_stored_proposal_test.go` (`rounded_fraction`, `rounded_positive`, `underflow_negative`) and the accepted `large_integer` control. Do not round or rewrite committed input. Approved: both recorded grants and stored proposals refuse contextual entries over 65,536 bytes or nesting over 64. Before switching a deployment, validate its existing original record bytes with its intended validator configuration; block cutover on refusals rather than trimming or rewriting records. All seven observed Go differences are accounted for (three numeric, four size/depth). This approval does not cover other accessed CEL int64/exact-binary64/token/exponent restrictions. Trusted hosts can set the per-evaluation CEL budget at validator construction (default 50,000; allowed 1 to 100,000). The lists.range cap remains 10,000. Exhaustion is a distinguishable refusal, not a semantic denial or an automatic retry. The 40-binding cost witness is resolved, not an exemption: larger inputs can still exhaust cost. Action membership remains a metered list scan per binding; actions need not be unique, so duplicate-key map construction is not equivalent. Schema uniqueItems work is outside the CEL budget; host resource isolation remains separate. |
| 4. Reference gate and cutover | At `0788b4dc` all nine frozen fixture cases passed (25 provenance files verified). Replaying existing Go cases against the frozen proposal schema check and binding normalizer gave 83/90 and 15/17 matching admission outcomes respectively, no broader Go acceptance. Five proposal differences are approved limits; proposal target containment and binding action membership are checks outside these TS helpers. Go also refuses extra members in proposal max_amount and stored bindings where these helpers accept them (the normalizer drops extra binding members). Approved: keep stored proposal max_amount and recorded capability binding objects closed; reject unknown members rather than dropping committed data. Neither TS helper is a full record validator. Before alignment, the recorded-grant comparison against frozen isAuthorityEntry found 49 of 66 agreements, 16 refused only by Go (binding content/membership, terminal checks, containment and resource limits), and one accepted only by Go (`recorded_controls`). Approved and implemented: recorded delegation and child controls reject extra members; matchers accept only sub and sub_profile, require at least one, and reject empty selector values. The recorded_controls grant now fails schema validation while its stored proposal still passes. Verified in disposable copies: disabling CEL pair uniqueness made binding_pair_conflict accept instead of returning artifact denied; dropping matcher minProperties made empty_matcher accept instead of returning an input schema error. TestConfiguredRecordAdmission passed for explicitly registered code_review in both roles, including target and policy refusals, commitment-before-policy ordering, and unregistered-default refusal. Completed: the default uses the embedded recorded and stored-proposal roles. The former comparison cases assert one default outcome per role, including the refusal stage. The typed payment validators and additional gate have been removed. |

### Binding-cost cutover evidence

- Whole-record sizing at `65a695865` (Go 1.26.5, darwin/arm64, synthetic, shared compiled validator, 160 calls per cell, 1 and 8 workers): all three budgets (20k/50k/100k) admitted 4 entries of 8 bindings and 8 actions each. With 4 entries of 80 bindings and 40 actions each, 20k exhausted while 50k and 100k admitted. At 50k and 8 workers this larger record reached 148 records/s and 80 ms p99. One 51,010-byte entry of 180 bindings and 40 actions exhausted even 100k. All bindings included a catalog digest. These local capacities are not a server SLO. The selected default is 50k; it does not promise admission of the 180-binding case.

- Resource decision probe at `65a695865`: 40 distinct bindings with a valid catalog digest on each exhausted the default 10,000 units even with one action (12,230-byte entry). With 40 actions and the matching action last (13,000 bytes), the result was also budget exhaustion. Both passed at 20,000. These are synthetic stored grants, not an inventory of deployed records or a guaranteed upper bound. Before switching a deployment, validate its original stored bytes under the proposed writer/reader configuration. Do not silently trim extensions or rewrite committed records.

- Fetched origin/main at d5b598815; it has no go-impl tree. The production recorded CEL and its fixture project each binding to decimal action length in Unicode code points, a colon, the action and the tool ID. The prefix fixes the boundary even if either string contains colons. A singleton comprehension evaluates the sorted list once, then checks adjacent keys. Duplicates return false; the cel-go transformMapEntry duplicate-key error would not meet this contract.
- cel-go v0.32.0 `ext/lists.go`: sortListByAssociatedKeys uses Go sort.Slice on indices (O(B log B) comparisons, not constant time per string comparison) and one result pass. Lists v4 ProgramOptions installs trackListSort, which conservatively charges quadratic cost, and a range tracker. No use of the quadratic distinctList. Both artifact identity preimages name the environment version and range cap. No payment Go callback, budget increase or schema change.
- The existing 40-distinct witness allows on both validators; temporary observation of EvalDetails.ActualCost on this recorded path measured 8877 of 10000. Existing duplicate and changed-operation duplicates are semantic denials. The added full-record pair `(a, :b)` and `(a:, b)` is accepted. Of the original 157 comparisons, 150 agree, 7 are narrower and 0 broader; with the collision case, 158 total, 151 agree, 7 narrower and 0 broader. The four size/depth and three proposal exact-number narrowings remain. Larger binding counts and many actions remain bounded by cost, not proved equivalent to legacy.
- Full Go verification with GOEXPERIMENT=jsonv2 and normal caches: two shuffled runs, vet, fresh race, build and formatting. No default switch, TS execution or index change.

### Prior recorded-grant evidence (before the binding-cost fix)

- Fresh origin fetch succeeded; origin/main has no go-impl/PROGRESS.md. Local authority_validation.go and capability_binding.go define the stored-role contract. No domain callbacks or new framework were added. Empty event names and actor matchers, open entry/delegation/child/matcher extensions, zero recorded child depth, and opaque proposal capability assertions retain their original semantics.
- Existing full-record comparisons exercise both isolated admissions on identical re-committed bytes. Selected witnesses: valid binding versus changed digest and nonzero final pad bits; valid versus invalid optional catalog digest; same pair with a changed operation; distinct tools; selector length 64/65; reordered terminal duplicates; valid open controls versus malformed matchers. No existing negative test was deleted; formerly unsupported valid controls now assert acceptance, while malformed approval/terminal fixtures still refuse.
- Measured final comparisons: 157 total, 149 agreements, 8 narrower, 0 broader; both intake policy denials pass. Of the original 113, eight previously narrower recorded-control cases become agreements. The eight remaining narrowings are four size/depth cases, three proposal exact-number discrepancies and the recorded binding-cost case. These are decisions, not approved deviations or a parity claim.
- Verification: GOEXPERIMENT=jsonv2 full shuffled tests twice, vet, fresh race tests (-race -count=1), build, targeted comparisons, gofmt and working/index diffcheck all passed. Index diff SHA-256 remains 347948e4afdc2e90c190ba245b6ee8c15e0af677d3fde3063ae919b948e9684f; prior staged and working slices remain intact.
- Size: nine files touched, <=216 incremental changed lines conservatively counting replaced edit spans, including this ledger; 62 lines are directly measurable against the unchanged index in the three previously clean tracked files. A pre-turn snapshot of pre-existing untracked files was not taken, so no exact whole-slice git numstat is claimed. No staging, commit, default flip or TS execution.

## C10d-5 historical checkpoint (superseded by the cutover ledger above)

- **Scope / freshness:** fetched origin/main (d5b598815); it has no go-impl/PROGRESS.md or go-impl tree. Read current local registry, legacy validators, payment integration and existing Go reference regression fixtures. Only this section and kernel/record_payment_compatibility_test.go are added by this slice; earlier staged/working work remains separate.
- **Harness:** 88 full-record comparisons send identical bytes through separate newRecordAdmission legacy-only and artifact-only configurations. Reuses production recorded schema/CEL and the existing partial proposal proof, explicitly adapts entry wrappers and adds recorded target containment. No typed validators run in the artifact branch, no opt-in additional-gate oracle, and construction errors cannot count as refusals. Every case asserts both expected outcomes and refusal role/stage; valid commitments are recomputed except two deliberate raw tamper cases.
- **Observed:** 61 outcome agreements, 22 narrower-artifact outcomes and 5 proposal over-acceptances. Agreement includes distinct proposal/grant money rules, target denial, malformed values, binding client-assertion opacity, untouched original numeric tokens (1e-1, large/tiny exponents, integer above int64) and both tamper gates. Agreement on refusal is not semantic coverage: recorded delegation/bindings and terminal controls are rejected wholesale by schema rather than validated.
- **Narrower:** recorded artifacts exclude otherwise valid approval flags, terminal conditions, delegation and bindings. Proposal artifacts exclude vendors, approval flags and terminal conditions; their catalog rule also rejects capped invoice.list/vendor.read that legacy stored proposals accept. Both artifact roles reject 70-level opaque nesting and oversized contextual entries that legacy accepts. The byte cap applies to {entry,target_resources}, not the complete record.
- **Over-acceptance / next fix:** the partial proposal schema leaves delegation opaque, accepting negative/fractional max_depth, zero/negative max_child_depth and fractional max_children rejected by legacy. Next most useful fix is explicit proposal delegation shape/integer/depth validation with these five witnesses, then separate stored-proposal semantics from the unsuitable catalog intake rule. Do not promote this partial candidate or remove LegacyPayment.
- **Verification:** current full Go worktree passed shuffled tests twice, vet, fresh race tests, build and gofmt/whitespace checks with GOEXPERIMENT=jsonv2 and normal system caches. JSON v2 varies the leading unmarshal error wording; assertions pin the stable type-conversion diagnostic instead. No TS execution, staged-tree checks, staging, commits, push, stash, default flip or parity claim. Index checksum is unchanged; no verification blockage.
- **Size:** 167 new test lines plus this 10-line section = 177 incremental additions, two files, no deletions or edits to prior slices. Existing tests and production artifacts are unchanged. Coverage is a representative candidate comparison, not exhaustive reference conformance, approval authentication or cutover readiness.

## C10d-4 host-owned model registry (incremental working slice)

- **Pipeline:** default legacy admission and configured artifact admission share strict wire preservation, envelope/commitment checks and role dispatch. An explicit LegacyPayment host entry retains payment's typed compatibility contract; artifact entries never pass through that decoder. This is not full legacy-validator replacement.
- **Host contract:** newRecordAdmission compiles trusted recordModelConfig sources into privately owned schema/CEL handles, with separate recorded and proposal roles; validateJSON uses the default orchestration. Missing roles, invalid sources, duplicate/empty model names and ambiguous legacy/artifact configurations fail construction; unknown/empty entry types and nil/zero handles fail closed. Request data supplies no registry or policy. Config mutations cannot change compiled admission; provisioned handles support concurrent read-only evaluation.
- **Context and bounds:** each artifact role consumes {entry,target_resources}, validated by its schema. Raw entry JSON is wrapped with validated Intent targets without domain resource mapping or commitment changes; insignificant whitespace can change. Artifact MaxInputBytes is explicitly required in [1,65536] and enforced before model parsing/schema work. Hosts must still bound complete records and trusted schema sources before admission; engine limits are not process isolation. Default legacy opaque extensions inherit no new byte/depth/numeric restrictions.
- **Illustration:** the test host explicitly registers code_review with the existing entry schema inside a closed contextual schema and a CEL repo-membership rule for both roles. The repo-alignment test rejects a repository outside Intent targets. This is a host-defined illustrative contract, not reference vocabulary or authentication. Default admission registers legacy payment only. Pins label actual source, model/role, limit and adapter/engine version, not approver or supply-chain trust.
- **Evidence:** complete records with mixed payment/code_review recorded and proposal arrays, legacy target regression, role-specific denial, target containment, malformed schemas/values, unchanged tokens/bytes, commitment-before-policy, true-plus-error, real CEL errors, invalid configuration, byte bounds, zero handles and concurrent use. No domain-specific Go type, callback or production branch for code_review; no artifact-failure fallback.
- **Verification:** final code passed gofmt, full shuffled tests twice, vet, fresh race tests, build and diff whitespace checks with GOEXPERIMENT=jsonv2 using normal caches. Independent review found no blocking defect and separately passed full tests, race tests and vet; its origin fetch timed out, so the verdict covers local content only. Commit remains pending. No staged-tree verification, staging, commit, push, TS oracle or repository cache. Prior denials were not retried. Earlier pending raw-boundary/artifact files and the seven-path staged numeric prerequisite remain separate work.
- **Size / boundary:** registry implementation and tests occupy 346 lines across record_admission.go and record_admission_test.go; this 10-line progress section makes 356 lines, excluding pre-existing raw/default forwarding and payment artifact integration. Full legacy artifact replacement, derivation/runtime, C11, approval trust and full parity remain open.

## C10d-4 raw default admission (working slice)

- **Implemented:** default admission retains raw authority/proposal arrays beside the concrete envelope. One shared consistency function checks Intent, provenance, time, counters, proposal pairing and JCS anchors before type dispatch. Unknown types refuse without payment-shaped decoding. The legacy adapter retains original-to-typed canonical comparison and all grant/proposal validators; the public DTO is unchanged.
- **Compatibility:** opt-in payment artifacts still receive original entry bytes after all commitments pass. No new default byte/depth/numeric limits. Tests exercise default dispatch with incompatible foreign shapes, raw authority/proposal tampering, malformed legacy shapes, canonical-equivalent tokens, large/deep opaque extensions and empty shadowed typed fields. Existing regressions pass.
- **Verification:** current full worktree passed shuffled tests twice, vet, fresh race tests and build with GOEXPERIMENT=jsonv2. Fetch succeeded; origin/main has no go-impl/kernel/record_json.go. No TS oracle, staged-tree verification, index changes, commits or pushes. The earlier staged-tree reconstruction/test denial remains unretired and was not retried; the existing seven-path numeric index remains 183 additions + 40 deletions, separate from this slice.
- **Size accounting:** 262 changed lines across the five files touched here, measured against the unchanged index plus the 98-line new test. This deliberately includes earlier pending integration edits in shared files; the staged numeric prerequisite and other pre-existing pending files are excluded. No staged-state verification is claimed.
- **Next:** replace the single legacy selector with a host-owned registry binding vocabulary and recorded/proposal roles to pinned schema/semantic artifacts. Artifact paths must consume raw entries without legacy DTO decoding, retain common commitments before policy, and enforce target containment through an engine-neutral contract. Add executable code_review admission through that same path, not a domain Go branch. Full legacy validator replacement, provisioning trust and C11 remain open.

## C10d-4 lazy numeric prerequisite closeout

- **Baseline / authorization:** vendor proof `170516234` is committed. Owner renewed authorization for explicit-path staging, two <=400-line commits and isolated staged-tree verification. The earlier staging denial was before execution; it is no longer an active closeout blocker. No push, merge or TS oracle execution.
- **Contract:** strict parsing and the full depth walk precede lazy CEL conversion. Unvisited numbers remain opaque; accessed numbers retain exact int64/binary64, token and exponent limits. Each evaluation owns a sticky conversion-error latch, including nested containers. Conversion failure takes precedence over simultaneous evaluation/cancellation errors; ordinary cancellation still preserves its cause.
- **Evidence:** direct/dynamic nested access, equality in both operand orders, membership, comprehensions, concatenation, presence/size, masked errors and short circuits; sequential and 32 concurrent calls prove latch isolation. Existing proposal/grant tests and proposal documentation accept unused fractional extensions without projecting or rounding bytes.
- **Verification:** staged-tree tests, vet and build must pass before the numeric commit; exact counts and final checks belong in the closeout receipt. No dependency change or public API added.
- **Split / scope:** numeric conversion, tests and proposal/grant semantics/docs form the first commit. Opt-in record integration, embedded assets, pipeline tests and milestone docs remain a separate pending slice. No generic/default admission replacement, authenticated provisioning, full parity or C11 claim. Historical unused-number refusal claims below are superseded by the lazy adapter. Existing notes remain untouched.

## C10d-2v bounded recorded payment vendors (working checkpoint)

- **Baseline / authorization:** implemented directly after `84e3aae45` in the existing worktree. Owner authorized implementation and verification, not commit/push. Initial origin fetch succeeded. A subsequent combined freshness/frozen-source inspection command was blocked by a guardrail and was not retried; no fresh frozen-source verification is claimed. Existing notes/caches preserved, no copy/fork/download or cleanup.
- **Delivered:** optional constraints.vendors, a nonempty array of nonempty strings, in the test-only recorded payment schema. Missing vendors, with/without max_amount, order, duplicates, case, whitespace and Unicode are accepted unchanged. Empty arrays/strings, null, scalars and nonstring items refuse at schema validation. No uniqueness, normalization, catalog or URI restriction.
- **Evidence / boundaries:** owner-supplied frozen `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945` authority-subset.ts:60-75 defines the rule; tests:42-58 cover narrowing separately. Proposal metadata:220-223 is broader than the proposal artifact, which still excludes vendors. No TS oracle execution or false proposal/full-reference parity claim.
- **Tests:** 38 vendor table cases (19 shapes, each with/without cap), five interaction/deferred-control cases and one independent literal original/JCS vendor golden added through the same real adapters/model.evaluate. Valid vendors plus NaN cap is CEL denial; malformed cap is schema error; unused 0.1 extension is an explicit CEL conversion error. The unsupported-key case now uses unsupported_control. Existing cross-model tests and code_review artifacts remain unchanged.
- **Verification / size:** Go 1.27.0 gofmt, complete shuffled tests twice, vet, fresh race tests (`-race -count=1`) and build all passed using existing caches. Final formatting and diff whitespace checks pass. Full delta against `84e3aae45`: 89 additions + 2 deletions = 91 changed lines across exactly five files, below the 111-173-line estimate and 400-line hard cap.
- **Limits / next:** no CEL policy, production Go, typed-validator, dependency or baseline payment.json changes. Other constraints including requires_action_approval/terminal_when/unknown keys still refuse; delegation/bindings remain deferred. Ordinary extensions remain opaque. Provisioning, numeric compatibility, full recorded authority, integration/removal, executed frozen comparisons and C11 remain open. GO-to-replace NO.

## C10d-2g standalone recorded-entry artifacts (committed checkpoint)

- **Baseline / authorization:** verified parent `8f0b86141ab02c235cec59498540abec817124a1`; origin fetched again before closure, and origin/main has neither progress nor foundation-map file. Owner authorized this commit only, no push or next-feature implementation. No production Go/dependency edits; existing notes/caches preserved.
- **Delivered:** payment max_amount subset and illustrative code_review standalone entries through the same real schema/CEL/typed-decision path. No domain callbacks. Lexical payment checks preserve decimal spelling, accept zero/large integers/18 fractional digits, and refuse signs/exponents/special values/invalid currency. Code-review semantics are unchanged from proposals; recording alone justifies no new restrictions.
- **Evidence:** direct frozen Git inspection at `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945` of authority-subset.ts, decimal-amount.ts and their tests, plus proposal metadata/intent and amount-bearing tests. README gives source boundaries and acceptance table. No TS execution or parity claim; trailing-newline refusal is intentionally stricter than inspected JS regex semantics.
- **Tests:** 57 recorded-entry cases, five proposal/entry contrasts and four cross-model evaluations cover lexical boundaries, error-stage distinctions, deferred-control refusal, numeric-extension refusal, independent JCS goldens and wrapper separation. Final contrast fixtures are explicit and fail on missing replacements instead of skipping them; all pass in the complete suite.
- **Verification / size:** under renewed owner authorization, normal Go 1.27.0 checks passed: gofmt, full shuffled tests twice, vet, fresh race tests (`-race -count=1`), build and diff whitespace checks. Exact final slice: 323 additions + 2 deletions = 325 changed lines across 12 files, below 400. The earlier mutation command was denied before execution; policies were restored, no mutation evidence is claimed and that command was not retried. Commit identity belongs in the final receipt, not its own contents.
- **Limits / review:** content validation is not complete recorded authority, authenticated approval, narrowing, target containment or runtime permission. Payment delegation/bindings and other constraints explicitly refuse; ordinary extensions stay opaque, while unused fractional JSON numbers still fail CEL conversion. Independent review found no blocking implementation issue; fidelity wording now claims deterministic parsing/goldens, not adapter-input observation. The reviewer confirmed restored policies but could not independently verify frozen citations after its inspection denial.
- **Next dispatch / gates:** preflight the next C10d-2 recorded-authority slice against deferred controls and full-reference coverage; inventory source/tests and size a coherent <=400-line change before implementation. No next feature implemented here. Artifact provisioning, numeric compatibility, integration/removal, executed frozen comparisons and C11 remain open; TS oracle execution remains unauthorized and GO-to-replace remains NO. A capped invoice.list passes standalone content validation because it has no proposal catalog-context check, whereas proposal admission rejects that non-amount-bearing catalog claim.

## C10d closure: typed decisions, CEL and two proposal artifacts

- **Authorization / freshness:** owner authorized pinned source inspection, review and separate commits, not TS oracle execution, push or main merge. Fetch succeeded; origin/main has no go-impl/PROGRESS.md. Local notes and build caches remain untracked.
- **Split:** `ccf6eeca5` contains typed decision/context plumbing, schema error context and tests: 101 additions + 60 deletions = 161 changed lines. `8d52f1ac7` contains CEL, dependencies and tests: 329 additions + 4 deletions = 333 changed lines. Proposal artifacts/tests and documentation are committed as `8f0b86141`: 279 additions + 2 deletions = 281 changed lines. Earlier pending-size estimates are superseded by actual Git counts.
- **Decision contract:** authorityDecision.Decide receives context and original JSON and returns (bool, error). Decisions cannot carry authority by type; true plus error fails closed. Transform envelopes retain strict result parsing and output schema validation. Stage wrappers preserve causes, not secrecy: library errors may quote content.
- **CEL contract:** trusted host compilation declares dynamic input, requires checked bool output and installs no domain extensions. Runtime error/unknown/null/undefined refuse. Strict original-number decoding preserves int64 integers and exactly representable binary64 values; other numbers refuse, even in unused extensions. Decimal strings remain strings. Mixed int/double comparisons can round; integral token 1.0 becomes int, affecting division/overloads. These tested limitations preclude general numeric compatibility or production admission claims.
- **Resource limits:** policy <=4096 bytes, parser recursion 64, adapter input <=64 KiB, converted nesting <=64, numeric tokens <=128 bytes and exponents [-400,400], CEL cost defaults to 50,000 per evaluation with per-iteration comprehension cancellation checks. Readers and writers of the same records should use the same evaluator version and cost limit. Context is checked before/after evaluation. Compilation, JSON/schema work and native CEL operations are not interruptible or process-isolated; the host must bound input before model parsing/schema work. No transformation cancellation guarantee.
- **Proposal proof:** test-only payment and illustrative code_review schemas/CEL/examples/JCS goldens use the SAME real private adapters/model.evaluate, with no domain Go callback/type/branch. 26 proposal cases, six early refusals and four schema-independence evaluations distinguish schema failure, semantic denial and allow, with no authority output. Original strings, order/duplicates, null/empty and extensions remain committed; unused 0.1 extensions explicitly refuse conversion.
- **Pinned review:** inspected metadata schema/hand validator, proposal validators and amount-bearing tests at `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`. Payment matches the documented narrow subset: target containment, two non-amount-bearing catalog claims, undeclared-action acceptance and proposal-only amount strings. Published max_amount is closed while the hand validator allows extra members; the fixture intentionally follows the schema. Other constraints/delegation/bindings and the full transport API are out of scope. code_review is illustrative, not a reference vocabulary. No additional scoped implementation defect found; no TS oracle executed or parity claimed.
- **Regression evidence:** prior mutation checks replacing both CEL policies with true failed the semantic-denial cases, then were restored. Real adapter tests cover numeric limitations, cost exhaustion, active/pre-cancellation, unknown results and unchanged original/JCS content.
- **Verification / final slice size:** each staged tree was reconstructed independently of unstaged/untracked work and passed full Go tests, vet and build under Go 1.27.0 with workspace caches. Final shuffled tests twice, fresh race tests, gofmt and diff whitespace checks all passed. The third slice is 279 additions + 2 deletions = 281 changed lines across 13 files. Total closure is 775 changed lines across three commits, each below 400.
- **Remaining gates (historical at proposal closure):** full reference proposal/record artifacts, numeric compatibility, authenticated artifact provisioning, integration/removal, transformations and executed frozen comparisons remained open. GO-to-replace NO. Recorded-grant work and C11 had not begun at that checkpoint; the C10d-2g section above supersedes recorded-entry status. Source inspection approval does not authorize TS oracle execution.

## C10d2a offline JSON Schema prerequisite

- **Baseline / scope:** parent `3868f9c58` contains C10d-1. Fetch succeeded; origin/main has no go-impl/PROGRESS.md. This authorized commit adds only a private deployment-schema compiler/adapter, tests and documentation; existing validators are unchanged. No CEL, reference/model artifacts, oracle execution, C11, push or GitHub writes.
- **Dependencies:** github.com/santhosh-tekuri/jsonschema/v6 v6.0.3, runtime indirect golang.org/x/text v0.14.0; go.sum also pins the library's test dependency github.com/dlclark/regexp2 v1.11.0. Inspected freshly downloaded workspace-accessible sources, never the denied external cached go.mod. Dependency/toolchain cache lives outside this worktree under .worktrees/go-schema-deps, not in the patch.
- **Contract:** one trusted self-contained document, draft 2020-12 default, embedded references and bundled metaschemas only; no filesystem/network loader or generalized registry. Unknown external references and dialect resources fail compilation. Library dialect-specific format behavior and content annotations are retained. No default insertion or coercion. Host provisioning must review schemas and bound inputs; cancellation, CPU and memory isolation are not implemented.
- **Fidelity / evidence:** existing strict Go JSON v2 admission precedes the library's exact json.Number decoding of original bytes for schemas and instances. Tests cover malformed schemas/instances, remote/file/relative/nested/dynamic ref refusals, real local-ref validation, required/closed/type rules, integers above int64, adjacent values above 2^53, decimal multiples and underflow. Original presence/null/empty/order/decimal/extensions survive, and the existing binary64 JCS/anchor contract is unchanged. Schema numeric equality is deliberately not JCS equality.
- **Regression evidence:** substituting strict-parser binary64 instances made large-integer, exact-const and underflow tests fail; restored exact decoding. An initial opaque URN base collapsed a relative ref onto itself in the library resolver; the hierarchical offline base fixes this and the relative-ref test passes.
- **Verification / size:** Go 1.27.0 full shuffled tests twice, vet, fresh race tests, build, gofmt and whitespace checks pass. Full delta against parent 3868f9c58 is 268 additions + 2 deletions = 270 changed lines across six files, including all new source/tests, go.mod/go.sum and docs. Cumulative BASE delta including these files is 4001 additions across 36 files. Intervening commit stats inspected; historical C10c-2's 529 changed lines do not waive this cap.
- **Isolation / identity:** one document per call, not one schema globally. Fresh compiler registries keep independent proposal/grant validators separate at the same fixed logical resolution address; the independence test checks both validators after compilation. Embedded IDs already work. The address is neither content nor digest; the compiled adapter does not explicitly retain original source or authenticate an artifact pin. Identity provisioning stays deferred; add multi-document loading only for a demonstrated need.
- **Next gate:** prerequisite only, not reference admission or parity. Trusted artifact identity/provisioning, CEL integration/resource controls and blocked frozen comparisons remain open. GO-to-replace remains NO; original local notes are preserved.

## Historical C10d-1 private protocol slice (committed as 3868f9c58)

- **Delivered:** private owned original/JCS JSON, deployment-bound model/bundle pin, schema seam and separate decision/transformation seams. Identity selects only the host's configured bundle; no artifact loader, digest authentication or public domain API. Same-model transformed output is schema-checked; decisions/denials carry no authority. Host input bounds and trusted immutable adapter provisioning remain consumer obligations.
- **Evidence:** protocol fakes exercise identity/operation/missing-adapter refusal before schema/policy calls, empty/zero model refusal, strict input/results, success-shaped transformation errors, exact input/output schema calls with invalid-object refusal, detached strings and unchanged commitments. Existing typed validators remain active and unchanged. No production CEL or JSON Schema adapter/dependency, reference artifact port, C11 snapshot or model-compatibility claim.
- **Verification:** Go 1.27.0: `go test -count=1 -shuffle=on ./...` twice, `go vet ./...`, `go test -race -count=1 ./...`, `go build ./...`, gofmt and diff whitespace checks pass. Ignoring transformation errors and output-schema errors made transform_error and TestAuthorityModelOutputRevalidation fail with allow=true; restored before final checks.
- **Scope / next:** 400 changed lines against ea9fc9f8f (337 new Go lines plus 63 documentation additions/deletions, including prior planning); at the hard cap, above the 350-390 preflight. Cumulative BASE delta is 3735 additions across 33 files. Historical commit stats were inspected: ea9fc9f8f itself contains 529 changed lines, not a precedent or waiver for this slice. Two new kernel files plus this progress/map update and preserved prior planning docs. Review before any commit or C10d-2 work. Real CEL/JSON Schema adapters, artifact provisioning, numeric fidelity/cancellation/limits and frozen comparisons remain open; the oracle denial was not retried. TS pin unchanged. Why does matching the configured bundle pin not authenticate an approver?

## Declarative authority closeout and next production slice

- **Checkpoint:** production remains `ea9fc9f8f210c32d689aa48dc64bc009258b33f3`; BASE, frozen TS and donor pins in PORT_PLAN.md are unchanged. This update changes local Go port documentation only, not production code/modules. No commit/push.
- **Direction / owner decision:** authority models use schema plus semantic artifacts; adding code_review needs no domain Go structs/callbacks. Envelope/Intent remain concrete. CEL plus JSON Schema is selected; OPA remains comparison evidence only. Keep decision and transformation contracts separate and engine-neutral so Cedar remains possible later, with no second runtime now or promise of artifact portability.
- **CEL evidence / follow-up:** the isolated team comparison reported 26 shared model cases, 12 output refusals, 11 failure cases and eight commitment paths passing. The harness was not retained locally; reproduce the checks during integration and address numeric conversion beyond its int64 bridge, active cancellation and evaluation limits. Engine selection is closed, not production acceptance.
- **Observed prototype checks:** `go test -count=1 -v ./...` PASS (0.533s), `go vet ./...` PASS under notes/authority-feasibility. 26 artifact cases (13/model), 12 output-contract refusals, 11 fail-closed cases; active interpreter cancellation and strict/JCS/anchor checks pass. Eight value-bearing paths checked production commitments; repeated/overlapping tests are not extra model cases.
- **Frozen oracle:** corrected extraction from five kernel-only files to 25 exact TS files using git ls-tree --full-tree. Nine selected decimal/currency/order/presence comparisons are prepared; **zero executed**. Local TS dependencies installed, but the command to extract required frozen config and run npm test received a new actual guardrail denial. No bypass/retry. Source inspection and 98 enumerated test declarations are not parity.
- **Map / limits:** local notes/authority-feasibility/{REPORT,INVENTORY}.md distinguish direct consumers, inspected tests and explicit deferred items. Full transitive runtime inventory remains open. Strict admission must precede policy; preserve original missing/null/empty/order/decimal/extension facts for JCS. Unknown/default/malformed/undefined outcomes fail closed; successful authority output must satisfy the selected model, while decisions/denials forbid values. Memory bounds and decimal-helper necessity remain unproven.
- **Gates:** GO-to-implement only the private C10d-1 representation/trusted identity slice; GO-to-replace NO. Resolve the oracle execution blocker before claiming comparisons. Keep existing typed validators until each replaced boundary has pinned parity and preserved regressions. No full TS parity, authenticated approval or accepted snapshot claim.
- **Next:** preflight C10d-1 (180-300 changed lines estimated): original-JSON model representation, trusted artifact identity, private consumer-owned interfaces and unknown/malformed/refusal tests, with existing admission still active. Then C10d-2 reference proposal/record artifacts, C10d-3 artifact-only second model, C10d-4 integration/removal, then C11. Derivation/projection/runtime/companions stay at their later stages.
- **Budget:** 400 changed lines including tests/artifacts/dependencies/docs/deletions is unchanged. The accumulated local experiment is not a production patch under that cap; copying/moving it requires sizing and coherent splits before implementation. The prior closeout documentation update was 51 changed lines; the subsequent owner engine decision is additional documentation work. Phase 0/D-01 and scenarios 0-14 remain open/not-started; learning confirmation is not inferred.

## Historical C10c-2 implementation, committed at ea9fc9f8f

- **Worktree / baseline:** `go-port-clean`; C10c-1 committed as `4b81a2c0b`. Learner authorized committing C10c-2; no push or main cutover. Frozen TS remains `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`.
- **Boundary contracts:** proposal intake and recorded grant validation remain distinct typed methods. Proposal amounts/client assertions remain untrusted; recorded amounts, vendors, selectors and child controls receive their supported value checks. Open extensions remain committed and opaque.
- **Bindings:** mandatory content, canonical SHA-256 digest encoding, action membership and per-entry action/tool uniqueness are checked without sorting committed arrays or authenticating catalog sources.
- **Private pipeline:** original-JSON preservation, C10c-1 consistency and C10c-2 authority checks compose in validateRecordJSON. No accepted snapshot API, policy derivation, runtime enforcement, new dependency or conformance claim.
- **Verification:** shuffled complete tests twice, vet, fresh race tests and build pass. Kernel statement coverage is 98.9%. Tests distinguish proposal/grant contracts, malformed authority with matching hashes, binding conflicts and unchanged committed content.
- **Learning checkpoint:** a matching commitment proves neither supported permission values nor approval trust. Review the complete gate before C11 ownership work; Phase 0/D-01 and scenarios 0–14 remain unchanged.
- **Next / architecture:** before C11, rework the generic kernel boundary so authority-specific types such as AmountLimit belong to the shipped vocabulary, not the kernel. Use JSON Schema plus one selected policy engine; a second needs a concrete justification. No engine selected or dependency added; PORT_PLAN.md remains unchanged.

## Historical C10c-1 checkpoint, subsequently committed as 4b81a2c0b

- **Worktree / HEAD:** `go-port-clean`, `.worktrees/go-port-clean`; readability patch committed as `ebd05f7f2`. No push or main cutover.
- **Reference / freshness:** frozen TS `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`, unchanged. Fetch succeeded; cached origin/main remains `99f5376a5`; the clean port is branch-local.
- **Authorization / preflight:** learner approved C10c-1 record consistency then C10c-2 supported authority semantics. C11 waits for BOTH. C10c-1 estimated 300–400 changed lines including tests/docs; no commit or next-slice implementation authorized.
- **Evidence:** frozen K creation-time invariant 792–822; KT effective-expiry/refusal/direct-basis tests 404/466/486/546; AS source-policy parsing; derive.ts resolveDerivationLimit 91–100. Rejected C10 regression assertions adapted to typed fields, not copied as a domain-map schema. No TS runner executed.
- **Private boundary:** record_json.go orchestrates original-JSON decoding then the private MissionRecord.validateConsistency method in record_validation.go. No public API, accepted DTO or ownership claim; named fields and existing constants govern invariants, not a second JSON-name registry.
- **Library layering:** typed invariants cannot recover omitted wire members. A regression test shows ordinary decoding of missing grant_id passes typed consistency but fails the JSON orchestration; direct typed-method tests also cover valid input and broken approval links. Authority semantics still waits for C10c-2.
- **Consistency:** required identifiers/identity content, nonempty sets, creation/effective/requested chronology, direct-basis actor/event/root links, organizational-only policy reference, integral counters/limits, requested ceiling, proposal/hash pairing and all three commitments.
- **Historical Intent:** reuse Intent.Validate at recorded creation time, with no wall clock or transport byte cap. Unknown nonempty states remain non-active; exhausted counts may be consistent but cannot authorize issuance.
- **Limits:** hashes supplied by a record establish no approval. Source trust, policy authenticity, activation rights, runtime enforcement, IDs, storage and atomic creation remain later work. Supported authority semantics are deliberately absent until C10c-2; a matching hash over empty actions passes this partial check and is tested explicitly.
- **Regression witnesses:** disabling chronology accepted all three bad time relationships; bypassing hash equality accepted five commitment tamper cases; substituting today's clock rejected the historical positive fixture. All mutations restored before final verification.
- **Verification:** complete shuffled tests twice, vet, fresh race tests and build pass; format/whitespace and final patch accounting checked before handoff. C01–C10b assertions retained, including original null/presence refusals; new tests assert the intended failure gate rather than incidental hash errors.
- **Patch size:** 335 changed lines against `ebd05f7f2`, including both untracked Go files and plan/map/progress updates; below 400. Clean C00-through-readability history inspected; no inherited donor implementation added.
- **Next / learning:** review C10c-1, then commit only when asked. Why can a perfectly matching authority_hash still describe unusable authority? Preflight C10c-2 separately, including proposal/derived extension differences; C11 remains blocked. Phase 0/D-01 remain open; scenarios 0–14 remain not-started.

## Historical library readability checkpoint, subsequently committed as ebd05f7f2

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
