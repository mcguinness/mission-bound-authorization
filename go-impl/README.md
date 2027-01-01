# Mission-Bound Authorization in Go

**Goal:** A developer can take a task from proposal through approval to an enforced operation using documented Go APIs, without payment fixtures or changes to the library.

## Where we are

**M3: Submission.** Run `GOEXPERIMENT=jsonv2 go test -v ./issuer -run '^TestRegionalSubmission$'` here. The [external caller](issuer/regions_test.go) reads [two regions](interop/regions.json), wraps the Intent as `{"intent": ...}` and passes the proposal array separately. `issuer.NewWithSubmissions` compiles the application's rules. `Submit` returns an interaction ID; `Submission` returns both original values. Neither region is authorized yet.

Pending data stays in memory for the issuer's lifetime. Use a bounded workload and authorize disclosure in the host. The ID is not a credential. A nil proposal is absent; the bytes `[]` request an explicit empty array.

| State on `go-port-01n` | What you can rely on |
| --- | --- |
| Accepted foundation through C22 (`1a3e1845c`) | Intent parsing, commitments, [snapshot persistence](issuer/README.md) and parts of approver authentication. Storing a record does not approve it. |
| Committed private proofs through `d3753a2a4` | Narrow Resource Access entries and check the result against both inputs. A test-only `code_review` model exercises the same host. |
| Private submission proofs (adfdd180c, db6941a22) | Validate payment or infrastructure proposals and mixed payment/review arrays. Tests cover exact Intent targets and refusal of a bad second entry. No issuer switch. |

**M2: Candidate preview.** The same test calls `host.DeriveCandidate(ctx, id, ceiling)` with a trusted east-only ceiling. The application checks each exact resource and action. The preview covers inspecting east but lacks `inspect` on west, so the comparison stops. Repeating with a west-only ceiling returns west, not a combination of previews. Neither call approves or executes anything. [Walkthrough](DERIVATION_PLAN.md) · [Checkpoints](PROGRESS.md#next-checkpoint-candidate-derivation).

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

CI checks the pinned TS baseline and the candidate on Go or TS changes.
When behavior changes, preserve the failing example and resolve the difference
before updating expectations. A pass covers proposal admission only. Issuer retention is checked in Go; later operations are outside this comparison.

**Compatibility:** `issuer.New(store)` and `kernel.ValidatePaymentProposal` remain available. Configured submission is opt-in. The shared cases also check Go issuer retention and refusal without insertion.

## What success looks like

An infrastructure developer asks to inspect two regions. Policy permits only one. The client can see which region survived and report that a comparison needs both. Even after approval, the resource server refuses the other region before making a downstream call.

## Where to look

- [Roadmap](PORT_PLAN.md#roadmap): milestones and how to demonstrate each one.
- [Architecture](ARCHITECTURE.md#implemented-boundaries-and-gaps): who checks what, including the proposed client-side Mission Shaper.
- [Evidence](PROGRESS.md#architecture-remediation-register): tests, refusals and remaining integration checks. [Foundation map](FOUNDATION_MAP.md) is historical.

From `go-impl/`, run the private examples with Go 1.27.0:

```sh
GOWORK=off GOEXPERIMENT=jsonv2 GOFLAGS=-mod=readonly go test -count=1 -v ./kernel -run 'Test(ResourceSetCommitments|ReviewPairDeriveSet|Submission)'
```

Check the named tests in the output as well as the exit code.
