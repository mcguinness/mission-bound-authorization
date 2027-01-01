# Derive a candidate for Alice

[Roadmap](PORT_PLAN.md#roadmap) · [Integration evidence](PROGRESS.md#candidate-preview) · [Integration gates](ARCHITECTURE.md#learning-sequence-and-integration-gates)

The configured issuer previews an explicit proposal. The host chooses the ceiling and checks task coverage. The private policy catalog can also map from policy alone. The public preview has no such fallback.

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

The source references below use the reviewed upstream snapshot `d6ba390c8`. The interop runner also checks the frozen TS tree and a candidate revision.

| Source at the reviewed snapshot | Consequence for this step |
|---|---|
| OAuth binding `draft-mcguinness-oauth-mission.md:967-988,1211-1233,1290-1297` | Each output needs a same-type proposal witness. Valid entries may be omitted by policy; malformed or off-target input is not a partial success. Narrowing is distinct from configured mapping. |
| OAuth binding `:1299-1315,1817-1820` | Goal text cannot change derivation. Preserve what Alice requested so later review can distinguish it from what survived. |
| `src/services/authorization-server/src/kernel/derive.ts:451-466,506-527,555-647` | The entries-only function delegates to a richer computation. Validate before filtering; preserve fragments. For a nonempty proposal with no surviving entry, TS reports `invalid_authorization_details`. |
| `src/services/authorization-server/test/governed-policy-approval.test.ts:631-652` | In this governed path, root policy can omit the write; insufficient authority-source coverage instead refuses. This is an analogy, not a regional fixture or permission to skip later checks. |

**Go choice:** return a preview, not the broadest guaranteed grant or a task verdict. Do not infer mandatory operations from prose or count entries. Two east fragments cannot substitute for west. An entry with only `inspect` cannot satisfy a requirement for `restart` too.

## Regional preview contract

With a configured issuer, a pending interaction ID and a host-selected `kernel.AuthorityCeiling`:

```go
candidate, err := host.DeriveCandidate(ctx, id, ceiling)
```

- **Trusted input.** Accept a distinct, typed ceiling, not a versioned policy. The host selects policy separately. A failed lookup stops the host before derivation. A type name does not establish trust.
- **Bounded narrowing.** Support exact `mission_resource_access` targets and literal actions. Intersect actions only when the host compiles the Resource Access definition with `WithResourceActionNarrowing()`. Otherwise carry only canonically equal entries unchanged. Refuse unsupported types, members, match modes and restrictions before filtering. No region extension, amounts, vendors or delegation in the public subset. Test multiple actions with a separate admission configuration, not by weakening the inspect-only example.
- **Ownership.** Check each fragment against its exact proposal and ceiling and the Intent targets. Discard pair indices. Return an independent candidate with a JSON array representation. Preserve original bytes, order, fragments and duplicates. Do not persist the preview or claim delegation provenance.
- **Nonempty ceiling.** Missing, empty or malformed ceilings are invalid input, never unrestricted or an explicit deny-all. Valid but disjoint operands yield no overlap.
- **Errors.** Make no overlap, invalid input, unsupported semantics and evaluation failure distinguishable with `errors.Is`. Preserve cancellation causes. Return no usable entries on error. Keep raw requests and policy out of diagnostics. Defer OAuth translation to the adapter.
- **Proposal presence.** Require a nonempty explicit proposal. Preserve omission versus `[]` at intake. Both are unsupported modes here. Never substitute the ceiling or enter configured mapping.
- **Boundary.** The configured issuer looks up its own retained submission. Reject foreign or unknown IDs and unconfigured issuers. Accept no replacement proposal or target list. Direct callers of `kernel.SubmissionAdmission.DeriveCandidate` must bind the proposal and targets to the same admitted Intent themselves. Admission alone never enables narrowing. Keep `pairHost` private and the legacy path unchanged.

No new storage, approval state, policy provider, HTTP contract, public plugin API or completeness flag. No issuance, capability-source synthesis or execution.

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

## Verification

Run from `go-impl` with `GOEXPERIMENT=jsonv2 GOWORK=off`.

- `go test -count=1 ./kernel -run 'ResourceTargets|ReviewPairTargets|DeriveCandidate'` exercises the shared host and public kernel boundary.
- `go test -count=1 -v ./issuer -run '^TestRegionalSubmission$'` exercises issuer ownership, task coverage and unchanged readback.
- `./interop/check.sh origin/main` checks the [regional cases](interop/regional-derivation.json) alongside the private set and submission suites.

Each call supports at most 64 targets, 64 proposal entries and 64 pairs.
Each entry is limited to 1024 bytes and each array to 64 KiB. This regional
Resource Access configuration requires one to four distinct literal actions
and refuses constraints, delegation, explicit match modes and other types.

For a separate custom type, [configure exact matching or permission intersection](README.md#try-a-second-domain).
The [external comparison](PROGRESS.md#external-preview-comparison) tests both
public preview paths. Approval checks remain private.
