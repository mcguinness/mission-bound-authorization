# Derive a candidate for Alice

**D0 reviewed. D1 and D2 are private proofs. D3 is implemented locally for review.** M2 authority after [M3 submission](README.md#where-we-are). [Roadmap](PORT_PLAN.md#roadmap) · [Status and evidence](PROGRESS.md#next-checkpoint-candidate-derivation) · [Integration gates](ARCHITECTURE.md#learning-sequence-and-integration-gates)

**Agreed:** Option A returns candidate entries only. Partial derivation is useful. The application decides whether the candidate covers the task. This document proposes the implementation sequence, not approval to start it.

## What the learner should see

Alice wants to compare east and west. Run `GOEXPERIMENT=jsonv2 go test -v ./issuer -run '^TestRegionalSubmission$'` from `go-impl` to establish the starting point. [The external caller](issuer/regions_test.go) reads [the regional fixture](interop/regions.json). Both regions pass intake because the application understands both, not because Alice can inspect them.

1. Keep the fixture's Intent verbatim. Its `target_resources` contains both exact URIs. The client proposes two `mission_resource_access` entries with `actions: ["inspect"]`.
2. The configured issuer returns a pending interaction ID. The host controls access to the request. Possession of the ID does not authorize disclosure.
3. A trusted application supplies this separate derivation ceiling, never taken from Alice's envelope:

```json
[
  {"type":"mission_resource_access","resource":"https://ops.example/infrastructure/east","actions":["inspect"]}
]
```

4. East matches the ceiling in type, resource and action. West has the same action but a different exact URI. It contributes no entry. The expected candidate is exactly the one-entry array above, independently constructed, not a copy of the ceiling by definition.
5. The comparison needs `inspect(east) AND inspect(west)`. The caller checks both exact resource/action pairs, reports west missing and stops the comparison. A best-effort inspection could instead present east for review. Neither path calls an infrastructure API.
6. Read back the original two entries and Intent byte for byte. Repeat with a west-only ceiling on the same ID: expect west alone. The prior candidate must not replace the original request or limit the next computation.

**Counterexample:** propose east alone under a ceiling covering both. The result is still east. Copying the ceiling fails here; copying the proposal fails in Alice's first run. Two distinct proposals can have the same candidate. A candidate cannot reconstruct a request.

## What governs the behavior

Go checkpoint `4d3c8f2f0`; current upstream `d6ba390c8`; frozen TS `0788b4dc1`. Read each revision with `git show <revision>:<path>`. Refresh `origin/main` before implementation and record changes separately. Do not silently advance the frozen pin.

| Source at current upstream | Consequence for this step |
|---|---|
| OAuth binding `draft-mcguinness-oauth-mission.md:967-988,1211-1233,1290-1297` | Each output needs a same-type proposal witness. Valid entries may be omitted by policy; malformed or off-target input is not a partial success. Narrowing is distinct from configured mapping. |
| OAuth binding `:1299-1315,1817-1820` | Goal text cannot change derivation. Preserve what Alice requested so later review can distinguish it from what survived. |
| `src/services/authorization-server/src/kernel/derive.ts:451-466,506-527,555-647` | The entries-only function delegates to a richer computation. Validate before filtering; preserve fragments. For a nonempty proposal with no surviving entry, TS reports `invalid_authorization_details`. |
| `src/services/authorization-server/test/governed-policy-approval.test.ts:631-652` | In this governed path, root policy can omit the write; insufficient authority-source coverage instead refuses. This is an analogy, not a regional fixture or permission to skip later checks. |

**Go choice:** return a preview, not the broadest guaranteed grant or a task verdict. Do not infer mandatory operations from prose or count entries. Two east fragments cannot substitute for west. An entry with only `inspect` cannot satisfy a requirement for `restart` too.

## D0: review the API and limits

Proposed call shape, not shipped code:

```go
candidate, err := host.DeriveCandidate(ctx, id, ceiling)
```

- **D0.1 A. Trusted input.** Accept a distinct, typed ceiling, not a versioned policy. The host selects policy separately. A failed lookup stops the host before derivation. A type name does not establish trust.
- **D0.2 B. Bounded narrowing.** Support exact `mission_resource_access` targets and literal actions. Intersect actions only with explicit permission for that pair from trusted configuration. Otherwise carry only canonically equal entries unchanged. Refuse unsupported types, members, match modes and restrictions before filtering. No region extension, amounts, vendors or delegation in the public subset. Test multiple actions with a separate admission configuration, not by weakening the inspect-only example.
- **D0.3 A. Ownership.** Check each fragment against its exact proposal and ceiling and the Intent targets. Discard pair indices. Return an independent candidate with a JSON array representation. Preserve original bytes, order, fragments and duplicates. Do not persist the preview or claim delegation provenance.
- **D0.4 A. Nonempty ceiling.** Missing, empty or malformed ceilings are invalid input, never unrestricted or an explicit deny-all. Valid but disjoint operands yield no overlap.
- **D0.5 A. Errors.** Make no overlap, invalid input, unsupported semantics and evaluation failure distinguishable with `errors.Is`. Preserve cancellation causes. Return no usable entries on error. Keep raw requests and policy out of diagnostics. Defer OAuth translation to the adapter.
- **D0.6 A. Proposal presence.** Require a nonempty explicit proposal. Preserve omission versus `[]` at intake. Both are unsupported modes here. Never substitute the ceiling or enter configured mapping.
- **D0.7 A. Boundary.** The configured issuer looks up its own retained submission. Reject foreign or unknown IDs and unconfigured issuers. Accept no replacement proposal or target list. Extend `kernel.SubmissionAdmission` with a separate derivation operation. Admission alone never enables narrowing. Keep `pairHost` private and the legacy path unchanged.

No new storage, approval state, policy provider, HTTP contract, public plugin API or completeness flag. No issuance, capability-source synthesis or execution.

**Review gates:** Confirm D1 byte limits before coding. D1 and D2 stay private. Review the concrete exported kernel contract, types, error matching and permission configuration before public integration.

## Implementation sequence

Estimates include tests, docs and deletions. Follow [patch and learning gates](PORT_PLAN.md#patch-and-learning-gates): one runnable capability per review, aim for 100-300 changed lines, never exceed 400. Re-estimate before each slice. If a safe slice will not fit, stop and propose a split. Do not remove tests or cross a trust boundary to save lines.

### D1. Derive across actual targets privately (estimated 220-300 lines)

**Question:** Can west be valid input even when only east survives?

Start with [pair.go](kernel/pair.go) lines 89-178 and [resource_set_test.go](kernel/resource_set_test.go) lines 75-179. The current helper accepts one target. Reuse its validation, intersection and independent containment checks. Scope: kernel pair orchestration, affected private rules and focused kernel tests. No issuer changes.

1. Establish the unchanged payment and resource test baseline. Take real Intent targets, not a fabricated target obtained from the entry itself. Check each proposal against those targets using the registered type's target member.
2. Bound input bytes, counts, output size and the whole Cartesian product before expensive work. Retain the 64-pair limit across the request, not 64 per target. Use overflow-safe arithmetic. Confirm concrete byte limits before coding.
3. Validate both entire sets before filtering. A valid unrelated ceiling is not an off-target proposal. A malformed unrelated ceiling invalidates the run. Never prefilter west to fit the single-target helper.
4. Visit proposals in order, then compatible ceiling entries in order. Keep duplicates and separate fragments. Never combine one rule's resource with another rule's actions. Skip a genuinely disjoint pair, not an evaluation error.
5. Parse and validate each output. Independently check it against that pair's proposal and ceiling and the real target boundary. Discard all accumulated output on failure or cancellation, including after the last containment check.
6. Refuse an empty overall result. Compare successful output to an exact expected array, not just an upper bound. An empty array also satisfies a subset test.

**Explain back:** Why can we omit valid west but not malformed west?

### D2. Repeat with a second model (estimated 100-220 lines)

**Question:** Did D1 accidentally assume every type uses `resource` and `actions`?

Immediately follow D1 with no intervening production expansion. The existing private `TestReviewPair*` proof covers the old path. Extend `kernel/review_pair_test.go` and its private fixtures for the changed path. Keep D1 orchestration, first model and tests unchanged. Run the same payment suite again.

- Use two actual `repo` targets and `operations`. Prove exact surviving operations, crossed-target refusal, missing registration or operation, malformed second input and independent containment. No domain dispatch in the host.
- Check the mismatch between review intake fields (`pr`, `paths`) and private derivation rules. Never strip fields to make the test pass. Document unsupported combinations. If the second model cannot exercise the same operation, stop before public integration and propose a bounded repair.
- This is AR-07 evidence for this operation, not a public `code_review` promise. Require both models through retained requests before approval work.

**Explain back:** Which checks belong to the shared host and which depend on the authority type?

### D3. Connect the configured issuer (estimated 240-350 lines)

**Question:** Can an external application derive a candidate without re-authoring Alice's proposal?

Scope: configured issuer lookup and method, the agreed kernel boundary, external `issuer_test` regional example, API docs and progress. Follow the ownership pattern in [regions_test.go](issuer/regions_test.go). No new payment parser, pending-record format or legacy switch. Recheck AR-01/02/04/07 before exposing the operation. M3's opt-in decision does not waive other gates.

- Retrieve an owned snapshot. Do not hold a pending-store lock across rule evaluation. Do not persist the preview. Exercise repeated calls, mutated caller buffers, wrong issuer and cancellation.
- Demonstrate the six-step walkthrough above using only public APIs. The application checks structured requirements separately. Show success for an east-only requirement and failure for west-only and both-region requirements against the same candidate.
- Document the supported subset and every refusal category. Keep trusted source verification and policy re-evaluation for Bob's later approval. Never let a caller pass a preview back as an approved Authority Set.

**Explain back:** Why is a successful candidate neither permission to inspect east nor evidence of a complete comparison?

### D4. Compare the shared behavior (estimated 120-260 lines)

**Question:** Does the same regional input produce the same entries at equivalent boundaries?

Scope: `interop/` regional vectors and runner, progress and local F02/U2 receipts. Inspect frozen `src/services/authorization-server/src/kernel/derive.ts:207-302` separately. Use isolated TS exports for frozen and current. Exercise actual derivation, not just M3's parser. Compare exact ordered entries, action lists, error stage and category. Report Go issuer ownership separately from TS kernel results.

Record each pin, command, dependencies, case, expected and observed outcome, negative control, skips, differences and decision. Do not count skips as agreements. Do not reopen M3's three payment differences or claim broad parity. A behavior difference needs an explicit disposition before claiming compatibility.

**Explain back:** What can a matching derivation vector establish that an intake test cannot?

## Acceptance matrix

`E` and `W` mean the fixture's exact `inspect` entries. The table describes expected tests, not results. Use private tests when intake would already refuse the input.

| Case | Expected observation |
|---|---|
| `E,W` or `W,E` under `E` | Exactly `E`; the two-region comparison remains incomplete. |
| `E` under `E,W` | Exactly `E`; no policy-only west. Compare with the first candidate and distinct original proposals. |
| `W,E` under `E,W` | `W,E` in proposal order. Both required pairs are present. |
| `W` under `E` | No overlap, no candidate. Same verb is insufficient. |
| Same structured request, changed goal only | Same candidate. No prose-based authorization. |
| Valid first match then malformed or unsupported sibling on either side | Refuse before intersection; no partial result. |
| Off-target proposal, even with matching ceiling | Refuse. A policy entry cannot add an Intent target. |
| Duplicate or split matches | Preserve each fragment. Two east entries still fail the comparison. |
| 64 valid pairs versus 65, including unrelated targets | At limit succeeds for compatible inputs; over limit refuses before pair evaluation. |
| Force a wider output against only one operand at a time | Each independent checker catches its own violation. |
| Late failure or cancellation | No earlier matches escape. Distinguish failure from disjoint input. |
| Missing policy, omitted proposal, `[]`, foreign ID or legacy issuer | No candidate or fallback. Verify the intended failure category separately. |
| Mutate returned candidate, then repeat and read back | Same fresh candidate and original bytes. No change after refusal either. |

## Verification and stopping point

From `go-impl`, record the baseline and rerun after applicable changes:

```sh
export GOEXPERIMENT=jsonv2
go test -count=1 -v ./issuer -run '^TestRegionalSubmission$'
go test -count=1 ./kernel -run 'ReviewPair|Resource(Pair|Set|Amounts)'
go test -count=1 ./...
go vet ./...
go test -race -count=1 ./...
git diff --check
```

Add the new focused test names and D4 command to the evidence log when they exist. Check formatting of changed Go files. In a disposable copy, demonstrate that removing each containment check or skipping preflight fails the intended assertion, not compilation. Measure all files including new ones against the last accepted checkpoint.

Stop after each review. Track implementation, verification, learner explanation and acceptance separately. D4 ends with a candidate and unchanged submission. Bob's approval under then-current policy, activation, issuance, enforcement and revocation are later work.
