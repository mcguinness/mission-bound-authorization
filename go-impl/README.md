# Mission-Bound Authorization in Go

**Goal:** A developer can take a task from proposal through approval to an enforced operation using documented Go APIs, without payment fixtures or changes to the library.

## Where we are

**M3: Submission.** The private validator works across authority types. The [issuer](issuer/pending.go#L74) still calls the payment validator. An external application cannot yet submit and run an infrastructure Mission end to end.

| State on `go-port-01n` | What you can rely on |
| --- | --- |
| Accepted foundation through C22 (`1a3e1845c`) | Intent parsing, commitments, [snapshot persistence](issuer/README.md) and parts of approver authentication. Storing a record does not approve it. |
| Committed private proofs through `d3753a2a4` | Narrow Resource Access entries and check the result against both inputs. A test-only `code_review` model exercises the same host. |
| Tested locally, not committed (AR-02A/B) | Validate payment or infrastructure proposals and mixed payment/review arrays. Tests cover exact Intent targets and refusal of a bad second entry. No issuer switch. |

**Next:** Compare submission decisions with the frozen TypeScript reference (AR-04). Record mismatches separately from the earlier stored-record comparison. Then prove the issuer retains the exact validated request for both models (AR-02C/D).

**Owner decision:** None needed for the comparison. Before switching, agree how applications configure the issuer, what happens to `issuer.New(store)` and `ValidatePaymentProposal`, and which behavior differences are acceptable.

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

The `TestSubmission*` cases require the local AR-02A/B changes. Check the named tests in the output, not just the exit code.
