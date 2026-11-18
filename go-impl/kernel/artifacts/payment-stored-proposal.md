# Stored payment proposal candidate

This is ledger item 1, not recorded-grant completion or a default switch.
The host uses `paymentStoredCandidateConfig`; intake fixtures are unchanged.

## Source-backed roles

- `authority.go:11-117` defines required resource/actions and the known control
  types. `record_json.go:40-57` compares original and typed canonical JSON:
  missing required fields, explicit null on known optional fields, null array
  elements, and unknown closed members cannot silently become defaults.
- `authority_validation.go:44-51,87-109` requires a nonempty resource and action
  array, nonnegative integral max_depth/max_children, positive proposal
  max_child_depth, and a nonempty terminal_when array. Empty action strings,
  vendors arrays/names, event names, selectors and child policy strings remain
  legal proposals. Amount and currency are strings, not grant lexical checks.
- Constraints, amount and terminal objects are closed. Entry, delegation,
  children and matcher objects are open. Matchers allow neither, either or both
  string selectors, including empty strings; admission does not match actors.
  Proposal capability_sources is entirely opaque, including non-array values
  (`authority.go:37-45`). No binding validation or authenticated authority follows.
- `record_admission.go:74-166` validates the envelope and commitments first,
  limits proposals to 64 entries, dispatches roles and wraps artifact inputs with
  trusted Intent targets. `authority_validation.go:16-38` requires containment
  for both stored roles. Candidate CEL enforces that same containment.
- Recorded grants additionally require nonempty action/vendor names, lexical
  money, distinct terminal conditions, valid selectors, nonempty child policies
  and binding checks (`authority_validation.go:54-81,130-147`). These are NOT
  imported into stored proposals; the recorded candidate remains incomplete.
- Intake's catalog exclusion is in `testdata/proposals/payment.cel:1-3`, not the
  stored legacy caller. Both capped invoice.list and vendor.read must pass
  stored admission but fail intake policy with a schema-valid input. Intake
  remains a separate partial proof, not a full stored-contract specification.

## Numerical and operational limits

Legacy delegation fields are float64 (`authority.go:84,108-110`), validated by
`recordInteger` (`record_validation.go:96`). Canonical comparison is binary64
JCS, so it cannot recover exact original numeric semantics. The candidate schema
uses exact JSON numbers: 9007199254740992.5, 0.99999999999999999 as child depth,
and -1e-400 can round to legacy-valid values but fail exact integer/minimum
checks. These three narrower-candidate witnesses are intentional disclosures,
not approved migration deviations. Integral 9007199254740993 remains accepted;
CEL does not access control numbers and need not force them into int64.

Ordinary extensions and opaque bindings remain committed, not normalized or
trusted. Existing byte, nesting and evaluation bounds still apply to candidate
inputs, unlike legacy; the byte cap measures the contextual wrapper. Numeric
opacity does not remove the whole-input nesting check. Full numerical parity,
resource-limit migration, approval trust and retirement remain open gates.
