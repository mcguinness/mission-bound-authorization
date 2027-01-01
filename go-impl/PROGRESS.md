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

## Foundation and issuer checkpoints

These commits identify the reconciled Go history. The [original evidence](https://github.com/jhrozek/mission-bound-authorization/blob/1f5879c4356912d8d5e1c9d5b8861ab3e18d400e/go-impl/PROGRESS.md#L459-L799)
preserves the detailed comparisons, historical commit IDs and source locations.
The frozen TypeScript reference is `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`.
See the [foundation map](FOUNDATION_MAP.md) for the earlier wire and commitment rules.

| Checkpoint | Decision and evidence |
|---|---|
| C10a–b, `ce3aedda2`, `2607e064d` | Typed Intent and record decoding rejects missing required fields, nulls, duplicate keys and trailing JSON. Preserve raw entries and declared extensions. |
| C10c, `3900aa17c`, `03ce5ef1c` | Direct and core record checks bind commitments, creation time, effective expiry and authority relationships. These checks cannot establish who approved a record. |
| C10d, `8bafad935`, `56bb1c3a9`, `3c9bbbc21` | Offline schema validation uses exact JSON numbers. CEL returns a boolean and a separate error. Lazy access avoids converting unrelated numbers. Tests cover large integers, underflow, denial and evaluation failure. |
| C11, `2bd464335` | [Snapshot tests](kernel/record_snapshot_test.go) mutate input, returned bytes and decoded views. Failed replacement preserves the previous snapshot. Decode enclosing JSON into a temporary before assigning. |
| C12, `05994b56b` | A seeded test verifies 18 random bytes encoded as unpadded base64url after `msn_`. Durable nonreuse remains open. |
| C13–14, `84f5f30ad`, `c4d5cbf5e` | The lifecycle matrix covers 6 changes, 3 no-ops and 19 conflicts. Active and suspended Missions expire at the deadline, measured in Unix milliseconds. |
| C15, `4e3066ba2` | [Issuer persistence](issuer/README.md) checks both unique keys, validates recovered bytes and isolates SQLite in its own module. |
| C16, `701a2f82c` | Two SQLite handles race with one winner. A stale snapshot or changed authority fails exact-byte comparison even at the same version. The writer refuses versions at or above 2^53 − 1. |
| C17, `4d9fbb8d8` | A due suspended Mission at version 7 reaches expired version 8 before resume is refused. Reopen preserves the result. A failed update preserves the original bytes. |
| C18–19, `181f5ddac`, `d72d7fe6f` | Recomputing a hash for $200 cannot replace the retained $100 Acme proposal. Duplicate IDs and presented evidence are refused. Omitted and empty proposals remain distinct. |
| C20, `ed0278dbe` | A scoped service credential authenticates the headless decision. Tests reject requester assertions, wrong interaction, wrong issuer and missing explicit approval. |
| C21–22, `f84859b05`, `5b009cc19` | A known Subject requires directional entitlement for another approver. Requested ACR and inclusive freshness limits apply to that approver. The legacy hint can nominate a Subject. [Review binding](#private-review-binding) uses a trusted selection instead. |
| C23a, withdrawn (AR-05) | Preserve refusal of a malformed unrelated ceiling entry. The discarded parser established no empty-ceiling semantics. See `git show d3753a2a4:go-impl/PROGRESS.md` for the experiment. |

## Payment cutover ledger (artifacts are the default)

At `7ed7605bc`, the default validator checks the envelope and commitments,
then applies each stored role's schema and CEL to the original entry in context.
There is no typed fallback. Validate deployed bytes under the intended budget
before migration. Stop on refusal rather than rewriting committed records.

| Boundary | Decision and evidence |
|---|---|
| Stored proposal | [Exact-number tests](kernel/record_payment_stored_proposal_test.go) reject rounded fractions, rounded positive values and negative underflow in delegation depth while retaining a large integer control. Intake policy remains separate. |
| Recorded grant | Delegation and child controls reject unknown fields. Matchers require a nonempty `sub` or `sub_profile`. Tests reject bad source or catalog digests, invalid terminal selectors, missing action membership and duplicate action/tool pairs. |
| Role separation | [TestConfiguredRecordAdmission](kernel/record_admission_test.go) exercises registered review entries in both roles, target and policy refusals, commitment checks before policy and refusal without registration. |
| Legacy comparison | After the binding-cost fix, 151 of 158 cases agreed. Four size/depth and three numeric cases narrowed admission. None broadened it. The cutover suite passed 145 full-record and 25 stored-proposal subtests. |
| Frozen comparison | Nine fixtures passed with 25 provenance files verified. Proposal schema and binding normalization agreed on 83/90 and 15/17 outcomes. Go also checks containment and action membership and closes proposal `max_amount` and binding objects. These helpers cover only part of admission. |
| Recorded controls | Before alignment, 49/66 frozen grant outcomes agreed, 16 failed only in Go and one passed only in Go. At `a7b01ad70`, the `recorded_controls` grant fails schema validation while the stored proposal still passes. Full parity remains open. |

Both roles reject contextual entries above 65,536 bytes or nesting over 64.
The deprecated gate also caps the whole record at 65,536 bytes. CEL budgets
range from 1 to 100,000 per evaluation with a 50,000 default. The range cap
is 10,000. Budget exhaustion is a distinct error. Schema work and process
isolation need separate limits.

[Payment validator budget tests](kernel/record_budget_test.go) complement the synthetic
probe at `65a695865`. Four entries with 80 bindings and 40 actions each passed
at 50,000 units. One entry with 180 bindings and 40 actions exhausted 100,000.
Length-prefixed action/tool keys distinguish `(a, :b)` from `(a:, b)`. Action
membership remains a metered scan because repeated actions are permitted.
