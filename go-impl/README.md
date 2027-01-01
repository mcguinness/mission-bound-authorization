# Mission-Bound Authorization in Go

**Goal:** A developer can take a task from proposal through approval to an enforced operation using documented Go APIs, without payment fixtures or changes to the library.

## Where we are

**Authenticated approval is in progress.** The library repairs and external
preview comparison are complete. The [private review check](PROGRESS.md#private-review-binding)
requires fresh consent when terms change. Public callers can preview candidates.
Approval, single-use consumption and durable activation remain open.

**Next we will bind** verified requester, client and presenter identities at intake
and carry them through [review](PORT_PLAN.md#authenticated-review-and-approval).

**Submission and candidate preview.** Run `GOEXPERIMENT=jsonv2 go test -v ./issuer -run '^TestRegionalSubmission$'` here. The [external caller](issuer/regions_test.go) reads [two regions](interop/regions.json), wraps the Intent as `{"intent": ...}` and passes the proposal array separately. `issuer.NewWithSubmissions` compiles the application's rules. `Submit` returns an interaction ID; `Submission` returns both original values. Call `Issuer.DeriveCandidate` with that ID and an independently trusted ceiling to [preview the candidate](DERIVATION_PLAN.md). An east-only result leaves west uncovered. Neither region is authorized.

With `NewWithSubmissions`, pending data stays in memory for the issuer's lifetime. Use a bounded workload and authorize disclosure in the host. The ID is not a credential. A nil proposal is absent; the bytes `[]` request an explicit empty array.

| State on `go-port-reconciled` | What you can rely on |
| --- | --- |
| Foundation through C22 (`5b009cc19`) | Intent parsing, commitments, [snapshot persistence](issuer/README.md) and private approver checks. Storing a record does not approve it. |
| Private derivation through `48be6b7dd` | Narrow Resource Access entries for one target and check both inputs. A test-only `code_review` model exercises the same host. |
| Opt-in M3 (`c615935ef`) | Submit and read back east and west. Mixed payment and review admission is tested separately. Discovery metadata remains private. |
| Custom preview (`d6e189ac3`) | The [external application](#try-a-second-domain) agrees with standalone and retained previews on eight review cases. |
| Private approval check (`9c581a3d7`) | The issuer reauthenticates the reviewer and compares the disclosed candidate, retained request and trusted policy before any write. |

[Phase 5.4](PROGRESS.md#phase-54-intake-and-private-derivation) rejects `success_criteria` on new Intents. In private derivation, both omission and `[]` can produce candidates from trusted policy. Submit preserves the distinction. The public preview rejects both with `kernel.ErrDerivationUnsupported`. Only canonically equal entries survive by default. Compile the Resource Access definition with `WithResourceActionNarrowing()` to allow literal action intersection.

Run `GOEXPERIMENT=jsonv2 go test -v ./kernel -run '^TestRegionalDerivation'` for the [private proof](kernel/regions_test.go). An east-only ceiling leaves west uncovered. The test reports that gap without approving the task.

[Phase 5.6](PROGRESS.md#phase-56-policy-selection) checks policy revisions and transform declarations privately.

### Try the public API

From `go-impl` with Go 1.27, run the examples and inspect the configuration.

```sh
export GOEXPERIMENT=jsonv2 GOWORK=off
go doc ./kernel.SubmissionConfig
go doc ./issuer.Submissions
go test -count=1 -v -run '^Example' ./kernel ./issuer
```

- [Validate and preview directly](kernel/example_test.go) without retaining a request.
- [Submit and preview](issuer/example_test.go) with an in-memory issuer.
- [Recover a historical snapshot](issuer/example_recovery_test.go) using a caller-owned store.

For submission alone, pass the result of `kernel.CompileSubmission` to
`issuer.NewSubmissions(rules, maxPending, ttl)`. Each service owns its IDs.
At capacity, a new submission reclaims expired slots or returns
`issuer.ErrSubmissionsFull`. Readback and preview stop at the earlier of
Intent expiry and the retention deadline. Call `PurgeExpired` to release
expired entries during idle periods. No background worker runs.
The host still authorizes disclosure.

Use [kernel.CompileRecords](kernel/example_test.go) to configure stored grants
and proposals separately. Parse original bytes with `Records.ParseSnapshot`.
[issuer.NewArchive](issuer/archive.go) requires independent evidence for each
exact revision and its historical model pin. Preauthorize successor bytes
before conditional updates. Verification must have no side effects because
another writer can win.

### Try a second domain

The [review consumer](examples/review/review.go) uses Go 1.27 and [local replacements](examples/review/go.mod) for both modules.
Start in `go-impl` with `GOWORK=off GOEXPERIMENT=jsonv2` exported.
```sh
cd examples/review
CGO_ENABLED=0 go test -v .          # Kernel and independent application
CGO_ENABLED=0 go test -v ./retained # In-memory issuer and independent application
go test -v ./archive         # Memory and SQLite, requires CGO and a C compiler
```

For PR 17, the application and both public preview paths keep only `read`.
The [shared cases](examples/review/internal/previewtest/preview.go) compare each path
with explicit expectations. The standalone test imports no issuer or SQLite.
The retained test uses `issuer.NewSubmissions` with the same compiled rules.
The application's original admission-only configuration still refuses kernel preview.

To retain an unchanged
entry under a canonically equal ceiling, use [WithPreview and PreviewExact](kernel/exact_preview_test.go).
Run `go test ./kernel -run ExampleSubmissionConfig_WithPreview -v` from `go-impl`.
The archive uses a separate record. Run `go test ./kernel -run '^TestPermissionIntersection$'`
from `go-impl` for the [private proof](PROGRESS.md#private-permission-intersection).
For [custom permission intersection](kernel/permission_preview_test.go), set
`Operation: kernel.PreviewIntersectPermissions` and `PermissionField: "operations"`
in the trusted preview configuration. Run `go test ./kernel -run ExamplePreviewConfig -v`.
Only select independent grants. Keep required checks in the unchanged scope.
The [private issuer check](ARCHITECTURE.md#private-review-binding) binds a
decision to one disclosure. Public approval and atomic consumption remain open.

## Keep schema extensions compatible

Run `./interop/check.sh` from this directory with Go 1.27, Node 22+ and pnpm.
It fetches origin/main and runs the same [submission cases](interop/submissions.json)
against isolated TS exports and Go. Pass a local commit instead to replay a candidate.
Go tests also run offline with cached Go dependencies.

- `frozen` checks the existing payment helper against the original TS source tree.
- `current` checks the private Go host and current TS parser with a
  [deployment-defined type](interop/vendor-records.json) beside payments.
  Go loads the schema and CEL rule. TS uses its own validation callback.
  Both must accept legitimate mixed requests in either order and refuse bad siblings.
- `ts-only` marks three open differences. Current TS accepts empty vendor lists,
  duplicate vendors and an undeclared action that the private payment fixture rejects.

CI checks the frozen tree and the reviewed current pin. It also checks the PR merge result or fetched main when that candidate differs from the current pin.
When behavior changes, preserve the failing example and resolve the difference
before updating expectations. Issuer retention is checked in Go.

The [13 regional cases](interop/regional-derivation.json) exercise the public kernel preview. See [the recorded differences](PROGRESS.md#candidate-preview).

The [derivation cases](interop/derivation.json) compare direct TS calls with
the private Go set implementation. Each name in an input or output array selects
one entry. Order and duplicates matter. TS error strings describe derivation
unless marked as intake errors. Go errors describe private categories.
[Transform checks](interop/transforms.mts) exercise TS declarations separately.
These checks do not establish issuer policy selection, approval or enforcement.

**Compatibility:** `issuer.New(store)` and `kernel.ValidatePaymentProposal` remain available. Configured submission is opt-in. The shared cases also check Go issuer retention and refusal without insertion.

## What success looks like

An infrastructure developer asks to inspect two regions. Policy permits only one. The client can see which region survived and report that a comparison needs both. Even after approval, the resource server refuses the other region before making a downstream call.

## Where to look

- [Roadmap](PORT_PLAN.md#roadmap) and [coverage plan](COVERAGE_PLAN.md) for milestones, decisions and acceptance tests.
- [Architecture](ARCHITECTURE.md#implemented-boundaries-and-gaps): who checks what, including the proposed client-side Mission Shaper.
- [Evidence](PROGRESS.md#architecture-remediation-register): tests, refusals and remaining integration checks. [Foundation map](FOUNDATION_MAP.md) is historical.

From `go-impl/`, run the private examples with Go 1.27.0:

```sh
GOWORK=off GOEXPERIMENT=jsonv2 GOFLAGS=-mod=readonly go test -count=1 -v ./kernel -run 'Test(ResourceSetCommitments|ReviewPairDeriveSet|Submission)'
```

Check the named tests in the output as well as the exit code.
