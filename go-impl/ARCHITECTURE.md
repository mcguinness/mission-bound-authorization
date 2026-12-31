# Go port architecture

[Current status](README.md#where-we-are) · [Roadmap](PORT_PLAN.md#roadmap) · [Evidence](PROGRESS.md)

This design record distinguishes the C22 baseline (`1a3e1845c`), private proofs
and proposed boundaries. The [reference pins](PORT_PLAN.md#independent-pins)
are independent of implementation progress.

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
Discovery metadata is private. Snapshot creation accepts
an already admitted snapshot, while recovery and CAS use default admission.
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

- Distinguish an omitted proposal from `[]`. C22 retains both cases separately;
  `kernel/record_validation.go:28-29` refuses a present empty proposal. Frozen
  `derive.ts:222-227` and `kernel/kernel.ts:662-666` treat it as absent, which
  can select configured authority and omit the proposal hash. Decide before
  enabling mapping. This is separate from an empty ceiling or empty result.
- Decide whether new Go intake should follow current TS and refuse any present
  `success_criteria`. Preserve historical verification for empty and populated arrays.
- Resolve whole-request currency refusal before integration. Frozen TS selects
  the ceiling currency, current TS refuses the request, and the private Go
  pair reports no overlap. Test a valid sibling in either order. Delegation
  omission versus narrowing also remains open.
- Decide empty-ceiling semantics and catalog coverage before adopting any
  configuration loader. The withdrawn C23a experiment accepted an empty array and checked
  only two known non-amount-bearing actions. The frozen deployment loader
  (`src/packages/demo-data/src/index.ts:515-536,575-612`) uses its catalog.
- Before switching or removing each legacy boundary (AR-04), agree the migration
  contract and demonstrate compatibility and parity with scoped frozen comparisons,
  approved differences and retained negative tests.
