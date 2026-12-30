# Proposal test fixtures

## Submission validation (AR-02A/B)

`TestSubmissionPayment` and `TestSubmissionReview` use `*-submission.schema.json`
with `{proposal,target_resources}`. The host checks exact membership of `resource`
or `repo` before CEL. The payment fixture restricts actions, amount syntax and
vendor lists more than the earlier proof below. The review fixture includes
`pr` and `paths`; the narrower derivation fixture rejects these fields.
Never strip them to make a submission fit. Neither fixture configures the issuer.

## Earlier proposal artifact proof

`TestAuthorityProposalArtifacts` compiles each schema and boolean CEL policy with
real private adapters, then uses the same `authorityModel.evaluate` path. Only
artifact filenames, synthetic test identities and expected cases differ. No
model Go type, callback, policy extension or production dispatch is added.
Test host composition is not trusted production artifact provisioning.

## Payment source boundary

Frozen reference: `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`:

- `src/services/authorization-server/src/kernel/authorization-details-metadata.ts`,
  `MISSION_RESOURCE_ACCESS_SCHEMA` and `validateMissionResourceAccessSchema`:
  required type/resource/actions, open entry extensions, optional object
  constraints and string amount/currency. This fixture covers only max_amount,
  not vendors, approval flags, terminal conditions, delegation or bindings.
- `src/services/authorization-server/src/kernel/intent.ts:554-634`,
  `validateAuthorityProposal` / `validateProposedEntry`: schema before semantics,
  resource containment and catalog-declared non-amount-bearing action refusal.
- `src/services/authorization-server/test/amount-bearing-admission.test.ts:80-133`:
  capped invoice.list and mixed vendor.read refuse; uncapped actions and capped
  undeclared vendor.delete pass. The CEL artifact captures those two catalog
  claims only, not a full catalog or its authentication/provisioning.

The test wrapper supplies one proposed entry and target_resources, not the
reference's complete array/transport/error-code API. Semantic invalidity is a
boolean denial here, not a reproduced TS exception. `NaN`/lowercase currency
strings deliberately pass proposal shape: no granted amount validation, decimal
comparison, derivation or runtime permission follows. The closed max_amount
object follows the published schema; the frozen hand validator is more permissive
about extra amount members. That known discrepancy is not runtime parity.

## Illustrative code_review

This is not a standard vocabulary or a frozen reference counterpart. Its schema
requires repository/positive PR/revision/paths/operations/checks, permits entry
extensions and forbids merge as an operation. Its CEL proposal rule requires a
nonempty revision and tests among required_checks when approve is proposed.
Declaring required checks does not prove they ran or authorize a review.

## Fidelity and limits

Original examples and independent JCS goldens retain string spelling, array
order/duplicates, null, empty and open extension content. Both models accept
schema-valid unused extensions containing 0.1 without converting their numbers.
Accessed numbers require exact CEL representation; a per-evaluation error latch
refuses failed conversions even if CEL operators mask the error. Nothing drops or
re-encodes extensions. Presence checks can convert values and conservatively refuse.
Structural depth and byte bounds still apply to unused content. This is not generic
numeric acceptance or full parity.
The test also checks schema independence, shape errors versus semantic denials,
no decision authority output, and identity/operation/missing-transform refusal
before parsing malformed input. No active validator replacement, accepted
snapshot, approval trust, transformation, derivation or runtime integration.
