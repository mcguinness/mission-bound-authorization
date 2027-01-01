# Go port architecture

[Current status](README.md#where-we-are) · [Roadmap](PORT_PLAN.md#roadmap) · [Evidence](PROGRESS.md)

This design record distinguishes the C22 baseline (`1a3e1845c`), private proofs
and proposed boundaries. The [reference pins](PORT_PLAN.md#independent-pins)
are independent of implementation progress.

## Library design

The Go port is a collection of importable capabilities. The issuer composes
them into workflows. Two criteria apply alongside behavioral compatibility.

- **Composability.** Can a developer use this operation in an existing Go
  application, configure it for their domain and supply their own integrations
  without adopting the authorization server or editing the library?
- **Understandability.** Can a developer or agent follow the flow from package
  documentation, exported contracts and runnable examples, predict a refusal
  and identify every state change without opening private implementation files?

### Choose an entry point

The arrows show Go imports. An application can start at any public package.

```text
issuer/sqlite  ──→  issuer  ──→  kernel  ──→  core
optional adapter    workflows    rules        JSON and commitments
```

| Task today | Public path | What the caller still owns |
|---|---|---|
| Verify integrity | `core.ParseStrict` and `core.VerifyAnchor` | Bound the input and obtain a trusted expected commitment. |
| Check a proposal without a server | `kernel.ParseMissionIntent`, `kernel.CompileSubmission`, then `SubmissionAdmission.Validate` | Supply time and trusted rules. Take targets from the same Intent. |
| Preview a candidate | `SubmissionAdmission.DeriveCandidate` | Supply the original explicit proposal and an independent ceiling. Check task coverage. [Preview limits](DERIVATION_PLAN.md) apply even to admitted proposals. |
| Retain requests without persistence | `kernel.CompileSubmission`, then `issuer.NewSubmissions` | Choose capacity and lifetime, authorize disclosure and schedule idle cleanup if needed. |
| Retain and preview a request | `issuer.NewWithSubmissions`, `Submit`, then `Issuer.DeriveCandidate` | Authorize disclosure and bound pending data. The interaction ID locates an in-memory request. |
| Reopen a snapshot | `issuer.NewArchive` and `RecoverMission` | Provide storage, expected issuer, compiled records and independent provenance. Check approval and live state separately. |

For example, the regional application asks for east and west. Either preview
path can return east alone. Only the application knows that a comparison needs
both. Neither path authorizes an inspection. See the [external caller](issuer/regions_test.go).

### Domain ownership

These are target responsibilities. The [repair plan](PORT_PLAN.md#library-repair-plan)
tracks the gaps. A domain boundary can live inside an existing Go package.
Split packages when a caller needs a separate import or a dependency belongs
outside the domain. Prefer concrete values for data and immutable compiled
rules. Define small interfaces where the consuming code needs a replaceable
dependency, as with `issuer.Store` and the optional `issuer.ConditionalStore`.

| Boundary | Owns | Handoff |
|---|---|---|
| Intent and pending interaction | Exact inputs, omission versus explicit empty proposal, verified identity bindings and single consumption | Provide a bound request to authorized reviewers. Keep raw readback with the trusted host. |
| Authority | Separate rules for intake, narrowing, containment, stored proposals and grants | Return a candidate or a specific refusal. Configuring one operation never implies support for another. |
| Review and approval | Reviewer entitlement, disclosed terms, effective lifetime and consent to exact revisions | Recheck terms at commit. Changed terms require fresh review. |
| Mission and lifecycle | Immutable approval facts, current state, expiry and revision | Decide authorized transitions. A stored snapshot alone cannot authorize a command. |
| Persistence | Exact bytes, uniqueness, concurrency and rollback | Keep issuer and model checks above the adapter. Use a separate transaction contract for [atomic approval](#runtime-approval-and-issuance). |
| Issuance and enforcement | Issuer checks eligibility at release. Resource server checks the actual operation before effects. | Each consumes its own trusted inputs and can refuse independently. |

The host supplies identity verification, policy selection, clock and storage.
Expose only the operations a caller needs. For example, a reviewer needs a
disclosure and a decision path, with no access to raw storage or state writes.
Keep domain defaults behind explicit constructors on configured paths.

### Public contract review

Start each package overview with the tasks it supports and the constructors
that enable them. Link to the owning contract for shared restrictions. For
each public operation document trusted inputs, limits, data ownership and
lifetime, errors, side effects on success and refusal, and checks left to the
host. Show a successful call and a refusal in executable external examples.

Give a fresh reader only `go doc` and those examples. Ask them to choose an
entry point, trace the next call, explain what persists and say where rights
first arise. If they need private source to answer, repair the contract.
Use the [field guide](../go-field-guide/README.md) for deeper source and
protocol traces.

## Decisions of record

- Go owns the Mission envelope, Intent, identity and lifecycle relationships,
  commitment construction and verification. Preserve original authority JSON,
  including presence, decimal strings, order and extensions. A matching hash
  establishes consistency, not approval, provenance or permission.
- Configure actions and reusable constraints as data. The deployment selects
  trusted, pinned JSON Schema and CEL artifacts for admission and decisions.
  A distinct authority type may implement its own private Go rules behind
  unchanged Mission orchestration. This does not expose a plugin API.
  Payment DTOs are compatibility work. A request cannot install policy.
- Keep boolean decisions separate from transformations that return authority.
  A denial, unsupported operation, engine failure or malformed output never
  supplies a grant. Do not fall back to another model. Keep error causes
  distinguishable for the caller. Engine types stay behind consumer-owned
  interfaces. See the [declarative authority gate](PORT_PLAN.md#declarative-authority-gate-before-c11).
- Applications own storage lifetime and adapter choice. The issuer owns record
  checks. The store preserves bytes and enforces atomicity and uniqueness;
  it does not interpret vendors, permissions or approval policy. SQLite is
  optional. See the [issuer contracts](issuer/README.md).

## Custom derivation

The host declares what a permission means. The kernel owns the bounded
operation and checks its result. The [external review consumer](examples/review/review.go)
implements its own intersection. The [standalone test](examples/review/standalone_test.go)
and [retained test](examples/review/retained/retained_test.go) each compare that implementation
with a public API using the same single-pair cases. The kernel offers two
opt-in operations for one custom type per compiled configuration.

For PR 17 the proposal requests `read, comment` and policy permits `read, annotate`.
The repository, revision, ordered paths and required checks match.

| Trusted configuration for this type | PR 17 result | Identical valid entries |
|---|---|---|
| Admission only, the current default | Unsupported | Unsupported |
| [Exact preview](kernel/exact_preview.go) | No overlap | Retain the original proposal entry |
| [Literal intersection](kernel/permission_preview_test.go) on `operations` | `read` | Keep permissions in proposal order |

**Declare the operation at construction.** Keep `DeriveCandidate` as the call
for direct and retained previews. Compile an optional typed preview definition
alongside the trusted submission rules. It selects a target member, an operation
and explicit ceiling and candidate contracts. The proposal keeps its own intake
contract. Reject incomplete or conflicting definitions. Pin the operation and
its version, member names, role contracts and limits with the model revision.
The host selects the ceiling independently. Request data cannot install rules.

**Preserve scope.** Exact preview requires canonical equality of the whole
entry. Literal intersection applies to one required top-level array of unique,
nonempty literal permissions. The deployment must establish that removing a
member can only reduce authority. Removing a required check can expand it.
Require a closed shape and compare every other member losslessly, including
presence and array order. Refuse numbers outside the supported exact domain.
Keep original input bytes for commitments. A valid scope mismatch or empty
intersection contributes no candidate.

The [permission implementation](kernel/permission_pair.go) trusts the host to supply closed
schemas for each role. It accepts one to four distinct permissions matching
`[A-Za-z0-9_.:-]{1,64}`. Scope numbers must be integer tokens from
−9007199254740991 to 9007199254740991. Fractions, exponents and negative
zero are refused before canonical comparison.

**Check each result twice.** The private [pair engine](kernel/pair.go)
preflights all operands and charges the full pair count before filtering.
Validate the candidate under its own contract. Check containment against its
specific proposal and ceiling separately, without repeating the transform.
On invalid input, unsupported semantics, evaluation failure or cancellation,
discard all output. Never substitute policy mapping for failed narrowing.

Keep arbitrary Go callbacks private. The application may preview other
semantics locally. A preview grants no rights. The [OAuth binding](../draft-mcguinness-oauth-mission.md#transformation-capabilities)
requires separate declarations for narrowing, delegation and projection.
Exact matching against a ceiling is a conservative Go policy choice.

## Implemented boundaries and gaps

| Checkpoint | Demonstrated | Not demonstrated |
|---|---|---|
| C01–C11 | Strict JSON, canonical commitments, direct/core record admission and owned snapshots. The private registry admits payment and illustrative code review in both stored roles (`kernel/record_admission_test.go:15-85`). | Configured models throughout intake, storage and derivation. A stored proposal, a submitted proposal and an approved grant have different contracts. |
| C12–C17 | IDs, state decisions, expiry before refusal, restart recovery and conditional writes against exact bytes (`issuer/internal/transition/transition.go:18-54`). | Authenticated lifecycle operations, permanent ID nonreuse, descendants, atomic event and terminal records, delivery and retry. |
| C18–C22 | The issuer retains the request, authenticates the headless approver independently, checks explicit approval, entitlement and authentication strength/freshness (`issuer/pending.go`, `issuer/approval_credentials.go`). | Evidence intake, effective disclosure, source trust, write governance, consuming approval, creating an approved Mission or issuing tokens. |
| AR-01/07 | `TestResourceSetCommitments` (`0f33149c5`) and `TestReviewPairDeriveSet` (`d3753a2a4`) exercise one private host. Permissions intersect; required checks accumulate. | Public extension API or runtime enforcement. The review rules are test-only. |
| M3 (AR-02) | Opt-in `NewWithSubmissions`, `Submit` and `Submission` support configured admission, including payment plus review, and detached original-byte readback in issuer-scoped memory. See `TestIssuerSubmissionInterop`, `TestConfiguredPending` and `TestRegionalSubmission`. | Durable pending state, authenticated requester, evidence and approval. The host authorizes disclosure. The interaction ID identifies the request. |

**Mission Shaper (proposed client boundary).** A client can construct Intent and
optional proposed authority directly or use a Shaper. Neither path supplies
trusted issuer policy. If the task requires both regions but only one survives,
the client must distinguish a valid subset from sufficient task coverage.
The resource server still has to check the actual operation.

**Where the paths stop.** The legacy payment helper and `issuer.New` remain
available. See [interop evidence and opt-in differences](README.md#keep-schema-extensions-compatible).
Discovery metadata is private. Legacy archives use payment defaults.
Configured archives check provenance on insert, reload and both sides of CAS.
The configured intake registry does not carry into those operations. CEL
evaluates bounded boolean decisions. Native rules transform authority.
The review pair fixture lacks intake's required `pr` and `paths`.

Mixed admission does not establish containment: `kernel/record_admission_test.go:53-65`
admits entries independently. Local artifact identity checks do not prove which
issuer admitted a historical snapshot. `CreateMission` is a storage primitive,
not an approval event. C22 checks requested authentication requirements, not a
complete deployment authentication policy.

## Learning sequence and integration gates

These are proposals, not a new public API or an implementation mandate.
The [remediation register](PROGRESS.md#architecture-remediation-register) tracks
acceptance. Steps 1–3 record the gates that shaped the existing private proofs.

1. **Derive one candidate privately.** Use native Resource Access rules, one
   target, one validated proposal and one trusted policy entry. A 100 USD Acme
   request under a 500 USD ceiling and the reverse must both yield exactly the
   expected 100 USD Acme grant, including action and currency. Check the exact
   output and commitments, not just an upper bound. An empty result or a 1 USD
   grant would also pass a mere upper-bound test. Distinguish an incompatible
   vendor from malformed data, unsupported semantics and evaluation failure.
2. **Challenge the result.** Bound evaluation and output. Parse and validate the
   result under its own contract. Independently reject a well-formed but wider
   candidate. Keep input commitments intact. Never copy `capability_sources`
   from either operand; resolve trusted bindings before committing authority.
   A standalone private shared-actions slice can come first if it validates
   inputs and output, checks containment and explicitly refuses unsupported
   semantics such as amounts. Test those refusals. This does not close AR-01.
   Retain C23a's malformed-sibling test idea, not its exported parser or
   artificial target. Keep C23b parked.
3. **Repeat with different semantics (AR-07).** From a working first-model
   baseline, add type-specific private rules without changing the shared host,
   the first implementation or its tests. Prove
   this in the same patch or the immediately following separately scoped patch,
   with no intervening production expansion. Require proof before integration
   or generic claims.
   `code_review` uses `repo` and `operations`, not `resource` and `actions`.
   Prove classification, projection, matching and containment separately when
   needed. A missing classifier cannot make `code_review.approve` read-only.
4. **Connect retained input privately.** Use the exact east/west submission
   from `TestRegionalSubmission` and a separately trusted east-only ceiling.
   Expect east only, independently check containment against both inputs,
   leave the retained bytes intact and flag missing task coverage. Characterize
   refusal, currency siblings and empty inputs first. Require pinned transforms
   and one review shape across intake, storage and derivation for mixed-model use.
5. **Keep set derivation bounded.** Validate all inputs before filtering. For a nonempty
   proposal, intersect each entry with each compatible policy entry. Preserve
   order, fragments and duplicates. Each grant needs a single same-type proposal
   witness, using its subset rule or unchanged carriage, and a compatible policy
   entry. Never borrow Acme from one rule and Globex's higher cap from another.
   For configured mapping, process each target-matched rule once. Bound total
   fan-out. The reference maps an empty result to `invalid_authorization_details`
   for a nonempty proposal and `access_denied` for mapping. See frozen
   `src/services/authorization-server/src/kernel/derive.ts:207-302` and
   `draft-mcguinness-oauth-mission.md:1210-1233`.

### Private review binding

The [issuer check](issuer/candidate_review.go) covers one in-memory review.
The trusted host supplies the Subject, compiled rules, declaration revision,
policy revision, ceiling and time independently at disclosure and decision.
A revision label cannot install replacement rules. Replacing the immutable
rules requires fresh admission. The host must provide current, non-reused revisions.

1. `discloseReview` authenticates the reviewer, checks entitlement and derives
   the candidate from retained inputs. Keep the returned terms issuer-side.
2. `checkReview` requires the random review ID and explicit approval. It
   authenticates again, rederives and compares the full terms. Discard stale
   reviews and disclose again on drift.

Success is repeatable and has no approval effects. A future transaction must
keep policy and terms current through consumption and enforce single use.

## Runtime approval and issuance

Learning order is not runtime order. These are integration requirements to
prove, not guarantees of the private C22 flow.

1. Before approval, bind an authenticated requester, client and presenter to the
   retained request and verify applicable submission evidence. Select the Subject
   using trusted issuer inputs independent of the request's `login_hint`.
   Enforce deployment and request authentication rules and directional entitlement.
2. Derive and classify the actual candidate. The reference deployment requires
   both a distinct approver and the approver role for writes. Verify authority
   source and activation rights separately: insufficient source coverage means
   refusal, not another silent reduction. Disclose proposal versus grant, subject,
   source, relevant verified facts, policy, expiry and derivation limits. Bind
   consent to those terms. Material changes require renewed review.
3. Before any new trusted consumer of creation, recovery or CAS (AR-03), prove
   issuer ownership and model compatibility on insert, reopen and revision.
   An imported snapshot is not trusted issuance
   input. Test incompatible configuration and wrong issuer. A pinned store that
   refuses incompatible reopen is an option, not a requirement for a migration
   engine. Keep the low-level store opaque.
4. **Direct OAuth approval:** recheck effective expiry and consume the interaction
   once. Couple active Mission creation and bound authorization-code issuance
   atomically. A unique event key or sequential provider calls do not prove this.
5. **Token issuance:** across redemption, refresh and exchange, bind caller and
   grant lineage and atomically check live state, expiry and issuance budget.
   Failed issuance must not consume a count. Race two requests for the last
   issuance and require exactly one success.

Compare the frozen OAuth binding at `:1732-1855,3751-3789` with the reference
`src/services/authorization-server/src/adapters/provider.ts:3098-3160` and
`src/services/authorization-server/src/kernel/authority-source.ts:14-26`.

## Remaining port and return points

- **Execution:** distinguish approved, live effective, token-carried and exercised
  authority. Live narrowing does not rewrite the original approval commitment.
  Verify tokens at receiving surfaces. Check business permission separately and
  enforce final arguments and any permit before the effect. Test independent
  refusals: 101 USD against a 100 USD Mission; 75 USD under that Mission with a
  50 USD token; an otherwise valid request after expiry; and an under-limit
  payment denied by business policy. See frozen `kernel/kernel.ts:1794-1819,2087-2112`
  under `src/services/authorization-server/src`.
- **Lifecycle and companions:** before relying on notifications, atomically
  persist revision, pending event and terminal marker where applicable. Publish
  only after commit and retry without advancing the revision. Before relying on
  delegation, test attenuation and rollback of a failed descendant cascade.
  Inventory replay, containment, status/signals, receipts and offline/cross-domain
  verification against the frozen reference. A retrospective receipt does not
  authorize a live effect or replace submitted approval evidence.
- **Integration:** browser/BFF session and CSRF controls, agent and downstream
  workflows, operations, frozen scenarios 0–14, current scenario 15 and role-specific
  parity and conformance remain open. Preserve historical D-01 review and
  D-02/D-03 and D-05 scope. See the [coverage plan](COVERAGE_PLAN.md).

## Decisions still needed

- [Phase 5.4](PROGRESS.md#phase-54-intake-and-private-derivation) separates new intake from historical verification and resolves private mapping and currency conflicts.
  Decide how durable approval commits an explicit `[]`. C22 still refuses it.
  Delegation omission versus narrowing remains open.
- Decide empty-ceiling semantics and catalog coverage before adopting any
  configuration loader. The withdrawn C23a experiment accepted an empty array and checked
  only two known non-amount-bearing actions. The frozen deployment loader
  (`src/packages/demo-data/src/index.ts:515-536,575-612`) uses its catalog.
- Before switching or removing each legacy boundary (AR-04), agree the migration
  contract and demonstrate compatibility and parity with scoped frozen comparisons,
  approved differences and retained negative tests.
