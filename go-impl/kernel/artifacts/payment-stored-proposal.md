# Stored payment proposal validation

`paymentStoredConfig` registers separate recorded and stored-proposal artifacts.
The common admission path checks the envelope and all JCS commitments before
model dispatch. Both roles receive `{entry,target_resources}` and require target
containment. Stored proposals are limited to 64 entries.

The proposal schema requires a nonempty resource and action array, nonnegative
integral max_depth and max_children, positive max_child_depth, and a nonempty
terminal_when array when present. Empty action strings, vendors arrays/names,
event names, selectors and child policy strings are legal proposal values.
Amount and currency are strings, not grant lexical checks.

Constraints, amount and terminal objects are closed. Proposal entry, delegation,
children and matcher objects are open. Matchers allow neither, either or both
string selectors, including empty strings. Proposal capability_sources is opaque,
including non-array values. In contrast, recorded bindings are closed and checked;
recorded delegation, child controls and named matchers are closed as well.
Neither role authenticates sources or performs runtime actor matching.

Intake's catalog exclusion (`../testdata/proposals/payment.cel`) is not a stored
record rule. Capped invoice.list and vendor.read pass stored proposal validation
but fail that intake policy after passing its schema.

## Numerical and operational limits

The proposal schema checks original JSON numbers rather than binary64-rounded
DTO values. 9007199254740992.5, 0.99999999999999999 as child depth, and -1e-400
fail exact integer/minimum checks. Integral 9007199254740993 remains accepted:
CEL need not convert a control number it does not access.

Both contextual roles refuse inputs over 65,536 bytes or depth 64. Extensions
remain committed and opaque, not normalized. Before deployment, validate
original stored bytes under the intended limits; block on refusals rather than
rewriting records. Hosts must bound whole-record resources separately.
