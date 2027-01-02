# Mission-Bound Authorization in Go

**Goal:** A developer can take a task from proposal through approval to an enforced operation using documented Go APIs, without payment fixtures or changes to the library.

## Where we are

**Authenticated approval is in progress.** The library repairs and external
preview comparison are complete. The [private review check](PROGRESS.md#private-review-binding)
requires fresh consent when terms change. Public callers can preview candidates.
Approval, single-use consumption and durable activation remain open.

Public `Submit` retains no verified identity. Only the [private intake path](ARCHITECTURE.md#private-review-binding)
can supply a request for authenticated review. The one-time credential
example is private. [Next work](PORT_PLAN.md#roadmap) covers external hosts.
See [the architecture](ARCHITECTURE.md#choose-an-entry-point)
to choose a package and [the evidence log](PROGRESS.md) for tested boundaries.

### Try the public API

From `go-impl` with Go 1.27, run the examples and inspect the configuration.

```sh
export GOEXPERIMENT=jsonv2 GOWORK=off
go doc ./kernel.SubmissionConfig
go doc ./issuer.Submissions
go test -count=1 -v -run '^Example' ./kernel ./issuer
go test -count=1 -v ./issuer -run '^TestRegionalSubmission$'
```

- [Validate and preview directly](kernel/example_test.go) without retaining a request.
- [Submit and preview](issuer/example_test.go) with an in-memory issuer.
- [Recover a historical snapshot](issuer/example_recovery_test.go) using a caller-owned store.

In the [regional example](issuer/regions_test.go), `issuer.NewWithSubmissions`
compiles the rules. Submit the Intent envelope and proposal separately.
Use the interaction ID to read back the originals or [preview](DERIVATION_PLAN.md)
against a trusted ceiling. Only east survives, leaving the task incomplete.
This constructor retains requests for the issuer's lifetime. Bound the workload
and authorize disclosure separately. An ID alone gives no access.

New Intents reject `success_criteria`. Submission preserves absent proposals
and explicit `[]`. Both yield `kernel.ErrDerivationUnsupported` at public preview.
Resource Access keeps canonically equal entries by default. Compile with
`WithResourceActionNarrowing()` to allow literal action intersection.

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

Choose [exact preview](kernel/exact_preview_test.go) for whole-entry equality.
For [permission intersection](kernel/permission_preview_test.go), set
`Operation: kernel.PreviewIntersectPermissions` and `PermissionField: "operations"`
in the trusted configuration. Select only independent grants. Keep required
checks in the unchanged scope. Both examples run with the public API tests above.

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
