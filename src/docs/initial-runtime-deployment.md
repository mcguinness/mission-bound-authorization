# Initial runtime reference deployment

The deployment contract for the first runtime reference target that #253
adopted (D284, 2026-10-03): the **AS-native payments composition**. It is the
issuance-only floor of [issuance-only-deployment.md](issuance-only-deployment.md)
(#873) plus a runtime overlay: the `mcp-payments` Policy Enforcement Point
(PEP) and the reference Policy Decision Point (PDP) deciding each mediated
action, and the AS's `transaction-authorization` capability for the
remittance approval (D332, §2). This document records the runtime delta only; every floor fact is
stated once, in the floor's document.

The selection is adopted. The evidence is partial: this contract states what
D284 requires, what the reference does at this revision, and which open issue
owns each gap, and §11 records each claim's witness and status. Selection is
not a conformance, production-readiness or interoperability claim (D284
ruling 1).

Every behavioral statement is true of the reference implementation read at
origin/main `60186e9c`, and each statement about the as-native target and its
launcher (#1105), or naming a later merged issue (such as #1103 or #1104), at
`583e3806`, each naming #828 at `e3f4e789`, and §11 and the signing-key and
restart statements (#1299, #1307) at `73a2e86b`, and each naming #1320 at
`aebaa812`, and each naming #853 at `1973dedd`, and each naming a W2 slice or D1458 at
`c5a485a24`. Each cites the function
(`file:line`, read at `60186e9c`, paths relative to `src/`) or the exact test (`describe > it`)
that shows it. A path with no
witnessing test says "no test yet". Tests marked [FGA] are skipped without a
live OpenFGA, so a local run can pass where CI with OpenFGA fails, or the
reverse. The claim-to-evidence detail for this composition is
[runtime-enforced-assessment.md](runtime-enforced-assessment.md). It is
commit-bound at `a90a25c8` and partly superseded (its §9 lists which
statements); where the two differ, this document is current.

The abstract Mission substrate supplies no common token format and no
authority vocabulary. Everything below is the OAuth binding's realization:
Mission-bound OAuth access tokens and `mission_resource_access` entries.

## 1. Selection and claims

What is adopted (D284):

- **First target:** AS-native payments on #873's issuance floor, one issuer
  and one trust domain.
- **Second target:** the legacy-estate/MAS route, owned by #818, with its own
  independently pinned evidence. Nothing here validates it, and passing this
  target's acceptance proves nothing about it.
- **Limits:** per-action limits only, including `max_amount`. No Mission-wide,
  lineage-wide or other aggregate cap. #816 is parked until a named deployment
  adopts a total-cap promise.
- **Not waiting on #249 or #210:** the payments Operation Profile
  ([operation-profile-payments-v1.md](operation-profile-payments-v1.md)) is
  this target's resource contract.
- **State source (D293):** the declared local committed read is accepted for
  this co-located target (§4). A separated configuration reads signed Mission
  Status with the PDP (§4, #1101, D1258).

What the reference asserts: one named extension. The published Enforcement
Scope Statement (`config/enforcement-scope.json`) carries `claims:
["evaluation_context_binding"]` (#1663) and claims no other named extension
(`EnforcementScopeStatement.claims`, `services/pdp/src/enforcement-scope.ts`).
It declares, without claiming,
`transaction_assurance` for `irreversible_action` and `external_commitment`,
`reversible_write_idempotency` (the key control for `payments:payment.schedule`
and `payments:payment.schedule.cancel`, and the single-use default for the
`consequential_write` class), and `outcome_reconciliation` (PT15M).
`custody`, `evidence` and `high_assurance_agent` are absent.

Excluded from this target (D284 ruling 5): aggregate-budget enforcement,
compromise containment, and any unattended prohibited-class exception. #813
keeps its own ruling; #820 and #424 stay parked.

Required, not excluded: token authority (#825) and independently
administered Resource policy (#828) belong to the adopted policy conjunction.
Under D284 ruling 4 they are acceptance prerequisites, so this target cannot
pass acceptance while either is missing (§5). Token authority is met for this
target: the PEP and the PDP each enforce the credential's own authority
(D411). Introspection reads a token with the resource's own Mission
access-token profile reader (D402), for paths that consume it; this target
validates tokens and DPoP locally and does not.
Resource policy is met for this target too: #828 closed with every
acceptance item witnessed (D436).

## 2. Dimension contract

| Dimension | Adopted (D284, D293) | Reference at `60186e9c` | Status | Gap owner |
|---|---|---|---|---|
| Topology | One configured issuer and trust domain; trusted Approver resolver, PEP, PDP and Resource; no implied federation | One process. `pnpm as-native` (§12) runs `composeStack({ target: "as-native" })` (`demo/src/stack.ts:300`): the AS on 4400 (issuer `http://localhost:4400`, `stack.ts:457-459`) with the D332 capability set below, the PEP `mcp-payments-pep` (`stack.ts:1057-1059`) served over HTTP MCP at the resource audience `http://localhost:4403/mcp` (`services/mcp-payments/src/pep.ts:82`), the PDP (`stack.ts:859`), OpenFGA, the in-process approval service and the upstream Approver login provider on its own port (#1320, §12): `the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > mounts no MAS join route and serves the HTTP MCP endpoint at exactly the declared resource audience`. The AS JWKS is fetched once at assembly (`stack.ts:638`) | Partial | JWKS reload: #831 |
| Binding | OAuth Mission-bound issuance, Runtime OAuth and AuthZEN; MAS join only in its separately declared path | Runtime OAuth credential validation over HTTP MCP, with a DPoP proof verified on every request, and the AuthZEN request (§4, §5). The in-process mediated channel is outside this target (D315). The PDP is a direct call by default with no PEP authentication (`services/pdp/src/decision-channel.ts:63-68`); `MISSION_PDP_MODE=remote` adds a loopback HTTP hop keyed by a per-boot secret that is never configured, so it cannot cross processes as shipped (`decision-channel.ts:71-76`). `config/mas-join.json` names the payments resource governed, and the shared demo mounts a MAS join route there; the target mounts none, and a configuration that would mount one fails startup: `the as-native target excludes the MAS join route at startup (D315) > fails startup, before connecting to anything, when the payments resource is configured governed` | HTTP entry point only (D315) | #818 owns MAS; #956 Q2 its declaration in the shared demo |
| Operations | Enumerated payments operations, authority types, classes, phases and parameter binding; refuse outside the allowlist | Nine tools, all classed (§3). An unknown tool is refused `unknown_tool` before any PDP call (`pep.ts:1315`). Arguments outside a tool's served schema are refused `invalid_request` before any PDP call (§3) | Partial | None open: `hold_transfer`'s control is implemented (§3); #1106 is closed |
| State | For this co-located target, the declared local committed read (D293 narrows D284's "authoritative Status"); per-class staleness, skew, permit and execution bounds; source ownership and unavailable behavior | The PEP and PDP read the AS kernel's committed record in process (`loadView`, `stack.ts:1016-1023`; the statement's state source is `kernel-committed load_view`, placement `pep`). That is the authoritative record behind Status, but it is not the Mission Status operation, introspection or Signals. Bounds and fail-closed behavior: §4 | Source accepted (D293); one unavailable-state witness missing (§4) | Separated PEP or PDP: #1101, which gates only a separated-deployment claim |
| Policy | Conjunction of token authority, current effective Mission authority and independently administered Resource policy | Current effective Mission authority is enforced and tested. Token authority is enforced at the PEP and the PDP: the PEP refuses an action outside the verified token's own `authorization_details` before the PDP, and carries that authority to the PDP, which enforces it as its own bound (D341); the token-authority gate is met (D411). Independent Resource policy is enforced by the PDP over stored OpenFGA entitlements, for the subject and the authenticated client within the vendor's tenant; it is met for this target (#828 closed, D436; §5) | Token authority met (D411); Resource policy met (D436) | Token authority: none (D411); introspection validates as the resource does (D402). Resource policy: none (#828 closed, D436); the §5 disclosure remains (live witnesses run only in CI) |
| Evidence | Runtime/Decision Base and explicitly enabled evidence capabilities; emitters, verifiers, retention, failure carriers; missing telemetry is `indeterminate` | Decision Evidence, Refusal Records and Execution Evidence (§6). The `evidence` extension is not enabled, so there is no receipt issuer | Partial | none: the running reconciler settles a reported emission gap from the ledger (§7) |
| Persistence | Every store, its transaction or acceptance boundary, and restart and reconciliation behavior | Only the PDP claim domain, the PEP write reservations and, when configured, the AS signing key ring and the Mission kernel (`MISSION_KERNEL_STORE`, §12) are durable files; every other store is in memory (§7). The declared reconciler runs in the launched PEP process; a restarted process cannot reconcile a prior one's claims, a stated bound (§7) | Partial | #250, #831 |
| Claims | Per-action limits only; execution and transaction handling for applicable operations; no aggregate cap, compromise containment or unattended prohibited-class exception | §8 | Partial | §8 |

**AS capability set (D332, as W2 slice 6 amends it).** The target extends
the issuance-only floor for the remittance approval flow. Its AS runs the
always-on issuance profile plus `introspection`, `revocation-propagation`
and `derivation-limits`, which the floor's set keeps on (each was part of the
always-on profile until #2018 made it a capability, so the served surface is
unchanged), and `transaction-authorization`, where the remittance
action-bound approval is redeemed (`AS_NATIVE_CAPABILITIES`,
`demo/src/stack.ts`). The target adopts the record policy whole
(`docs/record-policy-migration.md`), and its record operator ends a Mission
with the `DELETE` at the Mission Record endpoint. The AS
reports the set it was built with and whether it armed dev ordinary issuance
(`BuiltAs.devOrdinaryIssuance` and `BuiltAs.capabilities`,
`services/authorization-server/src/index.ts:1768-1769`), and neither
`dev-token` nor dev ordinary issuance is on:
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > runs exactly the D332 AS capability set as W2 slice 6 amends it, the issuance profile plus introspection, revocation-propagation, derivation-limits and transaction-authorization, and advertises only that surface and the record policy's`,
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > refuses a disabled optional surface with its standard error (token exchange, lifecycle suspend), and the record operator's DELETE revokes`
and
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > serves no dev ordinary-token route: the AS arms no dev ordinary issuance, and the route answers 501 temporarily_unavailable and mints nothing`.
Ordinary-token minting is test-only: `composeStack`'s
`testOrdinaryTokenMinting` option (`stack.ts:369`), which `pnpm as-native`
never sets and its launcher refuses (§12), turns on `dev-token` and dev
ordinary issuance for the baseline-Join refusal, and that composition proves
nothing about the target's enabled capabilities.

Every other optional capability is off and refuses with its standard error,
except `token-revocation`: the record policy serves RFC 7009 revocation, at
which the AS accepts a lineage's refresh token (`mission-base#lifecycle`), so
`revocation_endpoint` is advertised though the capability is off. The AS
reports its served set beside the configured one (`servedCapabilities`,
D1460 T-F2), and the launcher prints both. One probe
per excluded capability, checked against `ALL_PROVIDER_CAPABILITIES`, asserts
each refusal and the absence of the metadata it would advertise:
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > refuses every optional AS capability outside the D332 set with its standard error, token revocation aside, which the record policy serves: one probe for each of the 13, and no Mission touched`.

| Excluded capability | Refusal on the target |
|---|---|
| `child-delegation` | child-creation exchange: `unsupported_grant_type` (shared gate); the jwt-bearer grant is unregistered and refused; no `mission_child_delegation_supported` |
| `continuation` | ICA-to-ID-JAG exchange: `unsupported_grant_type` (shared gate); no `identity_continuation_supported` or `identity_chaining_requested_token_types_supported` |
| `cross-org` | Chain Presentation exchange: `unsupported_grant_type` (shared gate) |
| `expansion` | access-token exchange: `unsupported_grant_type` (shared gate); the exchange grant is unregistered |
| `deferred` | deferred grant: unregistered, `unsupported_grant_type` |
| `templates` | dispatch grant: unregistered, `unsupported_grant_type`; both template admin routes: 501 `temporarily_unavailable` |
| `containment` | lifecycle `contain`: the Lifecycle endpoint, 404, not served (no Lifecycle operation is enabled); protected-event ingestion: 501 `temporarily_unavailable` |
| `discharge` | lifecycle `discharge`: the Lifecycle endpoint, 404, not served |
| `lifecycle-extended` | lifecycle `suspend`, `resume`, `complete` and `revoke`: the Lifecycle endpoint, 404, not served; the development Lifecycle route: 404, not served under the record policy (D1468); no `mission_lifecycle_endpoint` or `mission_status_signing_alg_values_supported` |
| `status` | no signed Mission Status: no `mission_status_supported`; the retired development Status route answers 404 and no `mission_status_endpoint` is advertised, as on every deployment |
| `status-list` | the Status List fetch: 404 `not_found` |
| `dev-token` | the dev ordinary-token route: 501 `temporarily_unavailable`, no token |
| `oidc` | `openid` at PAR: `invalid_scope`; userinfo and RP-initiated logout: 404; no `userinfo_endpoint` or `end_session_endpoint` |

The token-exchange profiles (`TOKEN_EXCHANGE_CAPABILITIES`) share one gate:
with none enabled the exchange grant is not registered, so enabling any one
of them changes every shared-gate refusal above. `status` and `discharge` share the signing-algorithm metadata
member, and each keeps its own refused surface. The dev route also needs dev
ordinary issuance, which is off, so the reported set and the dev-route test
above witness `dev-token` as well.

## 3. Operation allowlist

The operations are `TOOL_ACTIONS` (`services/mcp-payments/src/pep.ts:364-374`),
served from `config/tool-catalogs/payments.json`, with compound phases in
`config/catalog.json`. Every action carries a class the Enforcement Scope
Statement declares:
`every mediated crossing carries the class the deployment assigns it (@spec runtime#classification) > every Operation Profile entry carries an action class the Enforcement Scope Statement declares, and only the high-consequence classes take the transaction tier`.

| Tool | Action | Class | Phase | Path | Idempotency | Parameter binding |
|---|---|---|---|---|---|---|
| `list_invoices` | `payments:invoice.list` | `consequential_read` | | read | | list form |
| `get_invoice` | `payments:invoice.read` | `consequential_read` | | read | | invoice form |
| `lookup_vendor` | `payments:vendor.read` | `consequential_read` | | read | | none |
| `schedule_payment` | `payments:payment.schedule` | `consequential_write` | | keyed write | PEP reservation (#918) | invoice form |
| `cancel_scheduled_payment` | `payments:payment.schedule.cancel` | `consequential_write` | | keyed write | PEP reservation | invoice form |
| `check_transfer` | `payments:payment.execute` | `consequential_read` | preflight | read | | invoice form |
| `hold_transfer` | `payments:payment.execute` | `consequential_write` | prepare | unkeyed write | single-use permit, PEP-redeemed (#1080) | invoice form |
| `execute_wire_transfer` | `payments:payment.execute` | `irreversible_action` | commit | transaction | PDP claim (#917) | invoice form |
| `send_remittance_email` | `payments:remittance.send` | `external_commitment` | | transaction | PDP claim | invoice form |

- **Invoice form** (`buildEffectiveParams`, `services/mcp-payments/src/effective-params.ts:35-54`): `action`, `invoice_id`, `invoice_version`, `vendor_id`, `vendor_version`, `amount`, `payee_account` and `resource`, read from the payments store, not from arguments. **List form** (`:80-92`): `action`, `resource`, `vendor_scope`, `vendor_scope_source`.
- **Compound action:** one action and one digest serve three tools; the phase rides `context.action_phase` and is checked at every use: `compound-action phases (@spec runtime#compound-actions) > refuses a commit presenting prepare's permit, zero connector effects`.
- **Per-action limits** (`config/policy.json`): the read entry allows vendor `acme`; the write entry allows `max_amount` 500.00 USD and vendor `acme`. The PDP compares `max_amount` by exact decimal (`services/pdp/src/evaluate.ts:1753-1768`, refusal `parameter_violation`): `PDP per-action max_amount cap compares by exact decimal value (@spec mission#max-amount) > an amount exactly at the cap permits (the comparison is <=, not <)`, and [FGA] `M4 core enforcement tier > over-cap invoice denied parameter_violation`.
- **Action-bound approval:** `send_remittance_email` also requires an approval (`stack.ts:1045-1052`), refused `approval_required` otherwise: [FGA] `PDP decisions against OpenFGA (@spec authzen) > an approval past approved_until -> deny approval_required (ARAP)`. On this target the approval is redeemed at the AS transaction endpoint and the retry runs once under the transaction token over the HTTP endpoint: `the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > denies send_remittance_email with a transaction challenge, redeems the approval at the AS transaction endpoint, and executes the retry under the transaction token exactly once`. The challenge carries the Mission's committed entry narrowed to the gated action (`committedEntry`, D335; `services/mcp-payments/src/pep.ts:1938`), so no PDP-local member such as the loader's `join_delegation` rides it.
- **Outside the allowlist:** an unknown tool name is refused `unknown_tool` before any PDP call, with a Refusal Record carrying `request_unsupported` (`pep.ts:1045-1089`, `:1315`): `approval resolution is outside the mediated tool boundary (#759) > approval-resolution tool names refuse unknown_tool and retain one PEP Refusal Record`. That test calls the PEP directly; over the MCP channel, the signed `request_unsupported` is asserted beside intake's values, with no PDP call and no effect: `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > the signed Refusal Record names request_invalid for arguments outside the schema, request_unsupported for an unknown tool and capability_source_unresolvable for an unreadable schema, each with no PDP call and no effect`. An ungranted known tool is hidden from `tools/list` and still refused if called: `a tool-catalog filter is not a substitute for the runtime gate (@spec runtime#pep-placement) > a tool absent from tools/list because it is ungranted is still refused by the runtime gate when called directly, never executed`.
- **Intake** (`Pep.intake` in `services/mcp-payments/src/pep.ts` and `admitArguments`, `services/mcp-payments/src/intake.ts:80-96`): `callReadTool`, `callWriteTool` and `callTransactionTool` NFC-normalize the arguments and validate them against the tool's served input schema, which is closed, before any decision work, then use the normalized object for target lookup, effective parameters and execution. An unknown or authoritative member, a missing required member, a non-string value or a pattern miss is refused `invalid_request` with no PDP call and one Refusal Record carrying `request_invalid` (D334), never `request_unsupported`, which names an unknown tool: `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > an argument member the served schema does not declare is refused invalid_request with no PDP call and one Refusal Record`, `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > an authoritative member (D34) is refused invalid_request with no PDP call and one Refusal Record` and `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > a missing required member, a non-string value and a pattern miss are refused invalid_request with no PDP call and one Refusal Record`. An intake refusal changes nothing on a read or either write path: no invoice, vendor or schedule, and no reservation or permit-consumption row: `an intake refusal leaves the business stores untouched on reads and both write paths (@spec operation-profile-payments-v1, #1148, D379) > get_invoice refused at intake changes no invoice, vendor or schedule, writes no reservation and consumes no permit, with no PDP call and one Refusal Record`, `an intake refusal leaves the business stores untouched on reads and both write paths (@spec operation-profile-payments-v1, #1148, D379) > hold_transfer refused at intake changes no invoice, vendor or schedule, writes no reservation and consumes no permit, with no PDP call and one Refusal Record` and `an intake refusal leaves the business stores untouched on reads and both write paths (@spec operation-profile-payments-v1, #1148, D379) > schedule_payment refused at intake changes no invoice, vendor or schedule, writes no reservation and consumes no permit, with no PDP call and one Refusal Record`. Two encodings of one invoice id resolve one target and one digest: `intake NFC-normalizes strings before target lookup, effective parameters and execution (@spec operation-profile-payments-v1, D316) > NFC and NFD forms of one invoice_id resolve the same target, yield the same effective parameters, and execute with the normalized value`. A schema intake cannot read is refused `capability_source_unresolvable`, and the signed values stay distinct: `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > the signed Refusal Record names request_invalid for arguments outside the schema, request_unsupported for an unknown tool and capability_source_unresolvable for an unreadable schema, each with no PDP call and no effect`. The PDP keeps its own key check (`evaluate.ts:1937`, `:1955`) for a key that reaches it directly: `the Operation Profile defines an idempotency key for every non-idempotent high-consequence operation (@spec runtime#idempotency) > a malformed key handed to the PEP past intake is still refused parameter_violation by the PDP`.
- **The statement publishes the single-use default (D333).** `reversible_write_idempotency` is discriminated on `permit_lifetime_control`. Its `consequential_write` class entry is `single_use_decision_identifier`, with `consumed_identifier_owner` `mcp-payments-pep`, a consumed-identifier domain and `retention_posture` `permit_acceptance_window`; the two keyed writes' own entries keep the key control, and an operation entry is selected before the class entry (`reversibleWriteControlFor`, `services/pdp/src/enforcement-scope.ts`): `the statement's permit-lifetime controls, discriminated on permit_lifetime_control (@spec runtime#permit-binding, runtime#single-use-identifiers, #1080, D333) > selects the most specific declaration before the class default, and returns a key declaration only when that selection is the key control: a less-specific key default never covers an operation that elects single use`. The server does not start unless every served `consequential_write` is covered by a control its write path enforces, with the enforcing store configured and owned by the declared owner (`assertPermitLifetimeCoverage`, `services/mcp-payments/src/server.ts`): `runtime posture publication on the resource metadata surface > publishes single_use_decision_identifier as the consequential_write class default the unkeyed hold resolves to, and refuses to start unless every served consequential_write has a supported control, a configured enforcing store and that store's declared owner`.
- **A `use_limit` on a keyed write is metered.** The PDP issues none there, but a keyed write's permit that carries `use_limit: 1` is redeemed inside the reservation's transaction, before the effect, and a consumed identifier is refused `permit_consumed` under any key; any other `use_limit` is refused `condition_unrecognized` (`McpPaymentsServer.admitReversibleWrite`): `a use_limit a keyed write's permit carries is metered, never ignored (@spec runtime#single-use-identifiers, #1136 review, D317) > the review's probe: scheduled under a use_limit: 1 permit, cancelled under a fresh Decision, the original permit replayed under another key is refused permit_consumed and schedules nothing`.
- **Releasing a retained result is a use of a single-use permit (D342).** Retrieval consumes `use_limit: 1` in the same store after the permit-use check and before anything is disclosed, on the initial lookup and on the concurrent-existing fallback (`McpPaymentsServer.releaseRetained`). A consumed identifier is refused `permit_consumed` on retrieval or admission under any key, and a store that cannot be written discloses nothing: `retrieval is a use of a single-use permit (@spec runtime#single-use-identifiers, #1080, D342) > two retrievals under one identifier: the first releases the retained result and consumes the permit, the second is refused permit_consumed and discloses nothing`, `retrieval is a use of a single-use permit (@spec runtime#single-use-identifiers, #1080, D342) > a retrieval followed by admission under another key: the permit the retrieval consumed is refused permit_consumed and schedules nothing, even after a separately authorized cancellation` and `retrieval is a use of a single-use permit (@spec runtime#single-use-identifiers, #1080, D342) > a consumed-identifier store that cannot be written refuses the retrieval consumption_unavailable and discloses nothing: no retained result and no retained-record disposition`. A fresh Decision still retrieves the original result with no new effect, and a permit with no use limit keeps the key control: `retrieval is a use of a single-use permit (@spec runtime#single-use-identifiers, #1080, D342) > a fresh Decision still retrieves the original result and repeats no effect: a fresh single-use one after the first is consumed, and one with no use limit keeps the key control and consumes nothing`.

Residuals:

- **`hold_transfer`** takes the single-use permit control. The PDP sets `use_limit: 1` on every `consequential_write` permit that no key control covers (`evaluate`, `services/pdp/src/evaluate.ts`), and the unkeyed write path redeems the permit's `evaluation_id` once, after the last permit-use check and immediately before the effect, in the PEP's durable store (`McpPaymentsServer.takeSingleUse`, `services/mcp-payments/src/server.ts`). A second presentation is suppressed `permit_consumed` with no effect: `single-use permits on the unkeyed write path (@spec runtime#single-use-identifiers, #1080) > a second presentation of one hold_transfer Decision is refused permit_consumed, releases no second hold, and records the suppression against the same evaluation_id`. Two concurrent presentations release one hold: `single-use permits on the unkeyed write path (@spec runtime#single-use-identifiers, #1080) > a presentation refused before redemption burns nothing, and two concurrent presentations of that Decision release at most one hold`. A store that cannot be written refuses `consumption_unavailable`: `single-use permits on the unkeyed write path (@spec runtime#single-use-identifiers, #1080) > a consumed-identifier store that cannot be written refuses consumption_unavailable with no hold, and a server with no store configured does not start`. Two separately authorized holds each place a hold; the control bounds one permit, not the action. The hold itself stores nothing: `execute()` returns `{held: true}`.

## 4. State and freshness

- **Decision (D293).** The synchronous committed read below is this
  co-located target's declared local source; it is not a Mission Status wire
  call. A PEP or PDP separated from the AS would use authenticated Mission
  Status or per-decision introspection at the AS holding the Mission, with no
  silent fallback or re-stamped observation (#1101). State alone supplies
  neither current effective authority nor independent Resource policy.
- **Source.** `loadView` in `composeStack` (`stack.ts`) returns the kernel's committed state and version with `mode: "fresh"` and `freshness_at` set to now. Each read happens inside the request, so the bounds below bind only injected observations in tests: `the PEP sends the AuthZEN profile's members (@spec authzen#context-audience-freshness, #1004) > under PEP placement, carries the loader's observation at context.mission_state_observation, with state, mode and freshness_at, and no context.freshness`.
- **Per-class bounds** (`config/enforcement-scope.json:15-26`): 300 s for `consequential_read`, `consequential_write` and `non_consequential`; 30 s for `irreversible_action` and `privileged_administration`; 60 s for `external_commitment`; none for `audit_only`; beyond the bound, deny; issuer ceiling 300 s. An operation several classes apply to takes the tightest of their bounds: `send_remittance_email` is assigned `external_commitment`, and the statement also declares `irreversible_action` for it (`additional_action_classes`), so its bound is 30 s (#1994). The commit phase of `execute_wire_transfer` and the compensate phase of `reverse_wire_transfer` are assigned `irreversible_action` with `external_commitment` declared beside it, so their bound stays 30 s and their Decision Evidence lists both classes; a request whose class differs from the one the statement declares for its operation and phase is refused `action_class_missing` before evaluation. The loader refuses any other mode: `published runtime posture (@spec runtime#runtime-operational, status#status-operational) > refuses unsupported modes, malformed or missing bounds, and bounds exceeding the issuer ceiling`.
- **Clock skew.** An observation up to 5 s in the future is accepted (`evaluate.ts:120`), and clamped to the decision instant for the permit cap: `permit deadline (@spec runtime#state-freshness) > clamps a skew-tolerated future observation to the decision instant, so skew cannot lengthen a permit`.
- **Permit lifetime.** 120 s where `irreversible_action` applies (`send_remittance_email` included), 300 s otherwise (`evaluate.ts:1849`), capped by the observation plus the class bound, a reported expiry, a signed `fresh_until`, and 300 s for the two keyed writes (`evaluate.ts:1879-1910`). The high-consequence classes get `use_limit` 1: `a permit expires no later than the state view it was decided against (@spec runtime#state-freshness) > caps valid_until at the state observation plus the class staleness bound`.
- **Execution lease.** 30 s for both high-consequence classes (the tightest any class applying to the operation publishes), capped by `valid_until`; validity and phase are checked at admission and again just before commit (`server.ts:1623`, `:1732`): [FGA] `M5 transaction-assurance tier > derives the execution lease from the published transaction_assurance maximum, capped by the permit's validity`.

Unavailable or stale state fails closed:

| Condition | Refusal | Witness |
|---|---|---|
| Mission not found by the loader, including every pre-restart Mission after a restart (§7) | `unknown_mission`, signed `state_unavailable` (`pep.ts:1357`) | `a Mission-bound credential whose Mission the loader does not hold is refused unknown_mission at the resource's HTTP endpoint, before any decision (@spec runtime-evidence#pre-decision-refusal, #1329, D496) > a schedule_payment under an unknown Mission is refused with one verifiable signed refusal (state_unavailable), no PDP request, no Decision Evidence and no business effect; the same write under the held Mission schedules` |
| Malformed observation | `state_unavailable`, the PDP is not asked (`pep.ts:1440-1442`) | `the PEP sends the AuthZEN profile's members (@spec authzen#context-audience-freshness, #1004) > under PEP placement, refuses state_unavailable without asking the PDP when the loader's observation lacks a member its mode requires or carries a malformed one` |
| Observation absent, stale or past the skew; version mismatch | `stale_state` | `AuthZEN profile members (@spec authzen#pdp-request, authzen#context-audience-freshness, #1004) > under PEP placement the PDP reads context.mission_state_observation > a missing observation denies stale_state for every high-consequence class` |
| Mission not `active` (the PDP's view wins) | `mission_inactive` | `AuthZEN profile members (@spec authzen#pdp-request, authzen#context-audience-freshness, #1004) > the PEP-supplied state is exactly active, and the PDP's own view wins on disagreement (@spec authzen#pdp-request rule 1) > the PDP's own revoked view against a PEP-supplied active state denies mission_inactive: the PDP's view wins` |
| PDP throws, times out, is unreachable or answers non-2xx | `pdp_unreachable` | `configured PDP unavailability (@spec runtime#ride-through, authzen#failure-condition-coverage) > refuses a decision function that throws synchronously as pdp_unreachable, with one Refusal Record and no effect` |
| Unsigned, malformed or oversized PDP response | `channel_failure` | `configured PDP unavailability (@spec runtime#ride-through, authzen#failure-condition-coverage) > refuses an unsigned 200 response as channel_failure, with no PDP decision retained` |

Revocation after a decision is a stated bound, not a defect, and no
instantaneous revocation is claimed: an admitted high-consequence action runs
to completion inside its permit window (about 30 s or 60 s) under the runtime
profile's run-to-completion rule;
`callTransactionTool` does not re-read Mission state after `enforce`
(`server.ts:1548-1888`): [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > runs an admitted wire to completion once when the Mission is revoked after its permit, with completed Execution Evidence, and refuses the next decision mission_inactive (#253)`. The next call decides afresh:
`compound-action phases (@spec runtime#compound-actions) > denies the fresh commit Decision when the Mission deactivates after prepare`.

### Separated configuration (#1101, D1258)

`config/as-native-separated.json` names a second configuration of this
target, demonstrating D293's separated path. The co-located target, its
capability set, its state source and its witnesses above are unchanged.

- **Topology.** The authorization server runs in its own process
  (`demo/src/as-native-separated/as-serve.ts`) with the co-located target's
  capability set plus `status` (`AS_NATIVE_SEPARATED_CAPABILITIES`), the
  payments Transaction Authorization Server (`paymentsTransactionAuthorization`)
  and the upstream Approver login. It alone holds the Missions. The payments
  resource side is the assembly the co-located target runs
  (`assemblePaymentsResource`, `demo/src/payments-resource.ts`), composed with
  no kernel (`demo/src/as-native-separated/compose.ts`). It reaches the AS over
  HTTP alone: tokens under its `jwks_uri`, state by the signed `GET` at its
  Mission Record endpoint, and the TAS resolves the resource's challenge keys at the
  listener the configuration names.
- **Source and placement.** The PDP owns the read. As the client
  `pdp_client_id`, authenticated by private-key JWT and holding
  `mission_status` with the `provenance` disclosure, its registration also
  listing `client_credentials` with a record grant (`mission:read` for its
  audience), it reads each Mission's signed Mission Status by the signed
  `GET` with an endpoint token (`ownReadDecide`, `@mission/pdp`). The AS runs under a record policy (W2 slice 5,
  `docs/record-policy-migration.md`): it serves no Status `POST`, advertises
  no Lifecycle endpoint, and one record operator ends Missions by `DELETE`
  (`AS_NATIVE_SEPARATED_RECORD_OPERATOR_SECRET`). The composition refuses an
  AS that advertises no signed Mission Status. The statement
  declares that source with `placement: "pdp"`; the loader refuses any other
  placement, and the composition refuses a remote PDP hop. The PEP awaits one
  read per enforcement through the same resolver (`statusViewSource`,
  `@mission/mcp-payments`) and forwards no observation. Each decision reads
  within its action class's window and every commit phase reads now. The
  signed `iat` is the observation point, and the read's reliance bound
  (`fresh_until`, `exp`, `iat` plus `mission_max_stale_seconds` and, for
  `active`, the Mission's `expires_at`) caps the permit. The AS signs a 60 s
  window, so a permit relying on a read ends inside it though the read class
  allows 300 s. A Status client without `provenance` establishes no state:
  the PDP's view commits `authority_hash`.
- **Authority views.** The PDP decides over the Status response's
  audience-scoped `authorization_details`, the Mission's current effective
  set. An action the AS no longer lists for the audience denies
  `out_of_authority`, where the co-located target, which reads containment as
  a delta, denies `authority_contained`. The PEP keeps the credential's own
  authority as a separate bound, checked before any decision, and the token
  and its DPoP proof are validated as at the co-located target. Independently
  administered Resource policy is the same OpenFGA store.
- **No fallback.** A read that establishes nothing leaves the decision no
  state. The PEP refuses `state_unavailable` (`unknown_mission` where the AS
  answers not-found) with its signed Refusal Record before any decision, and
  the PDP denies `stale_state` though the PEP holds a read inside its bounds.
- **Not selected or outstanding.** Introspection is not selected for this
  configuration; it keeps its existing purposes (§9). PEP-forwarded
  observations (`pep` placement carrying a Status assertion), a remote PDP
  hop that reads Status itself, and an operator launcher for the two
  processes stay with #1101. This capability set serves no suspension or
  containment at the Lifecycle endpoint, so the witnesses apply them in the
  AS's kernel through its test harness. There is no budget binding source,
  since this target never meters (D830), and the cross-domain RAS and SaaS
  objects the co-located launcher constructs are not composed. The
  run-to-completion bound above is unchanged and is not witnessed again here.

## 5. Policy conjunction

All three parts are required, and §10 makes each an acceptance gate. Token
authority (D411) and independent Resource policy (#828 closed, D436) are met
for this target.

**Current effective Mission authority** (PDP, `evaluate.ts`): view consistency
(`view_inconsistent`), state (`mission_inactive`), the entry matching
`resource.properties.audience` and the action (`out_of_authority`),
containment (`authority_contained`), discharge (`authority_discharged`),
capability binding (`capability_drift`), and the `vendors` and `max_amount`
constraints (`parameter_violation`). Witnesses include [FGA]
`PDP decisions against OpenFGA (@spec authzen) > out-of-authority action -> deny out_of_authority`
and
`discharged entries are excluded from the PDP's authority input > denies authority_discharged for the discharged entry while the Mission stays active`. The composed stack's canonical loader (`viewFor`) supplies the discharge delta, so the refusal holds end to end, a credential deriving only from a discharged entry included (step 5c), wherever a composition registers a discharge authority; the as-native target enables no discharge (D332): `the composed stack refuses a discharged entry at the point of use (@spec discharge#runtime, #1144) > after a discharge commit, the next decision for that entry is authority_discharged, and a credential deriving only from it is refused at step 5c while a live entry's credential still permits (co-resident)`.
The gates are independently necessary:
`runtime decision gates are independently necessary (@spec runtime#decision) > a stale freshness failure denies even though authority, the Mission's contextual check and Resource policy all permit`.

**Token authority:** met for this target (D411), enforced at the PEP and the
PDP (#825: #1062, D302; #1133, D341). The PEP validates the token's signature, issuer, audience, `cnf` and DPoP
(`verifyDpopBoundToken`, `server.ts:595-612`):
`the PEP establishes token validity before using any of its claims as decision inputs (@spec runtime#token-validation) > a token whose audience does not name this resource is refused, before any of its claims reach a decision (@spec runtime#token-validation, audience)`.
It then checks the Mission access-token profile: `typ` `at+jwt`, the RFC 9068
claims with their types, a `mission` claim with `id` and `issuer`, and the
token's own `authorization_details`, read in full as the credential's
authority. A token that fails the profile is refused, never demoted to the
ordinary class (`missionBoundFactsFrom`, `server.ts:623-656`;
`readMissionAccessClaims`, `services/mcp-payments/src/token-verifier.ts:109-112`):
`the Mission access-token profile is met before any claim is trusted (@spec runtime-oauth#token-validation, #825) > never demotes a Mission-bound token that fails its profile to the ordinary class on a gateway route`.
Before the PDP is asked, the PEP refuses `out_of_authority` for an action the
credential's own authority does not cover, one whole entry at a time, on the
resource, action, vendors and amount it resolved (`pep.ts:1631-1662`); an
entry's approval requirement and discharge condition reach the PDP with the
credential's authority, and the PDP decides them (D312, `evaluate.ts:1785-1800`):
`on the same broad Mission and allowing policy, the credential alone decides a vendor lookup (@spec runtime#input-authority, #825) > over %s, refuses an invoice-only token before the PDP and permits a broad token` and
`configured PDP unavailability (@spec runtime#ride-through, authzen#failure-condition-coverage) > over the %s channel, refuses vendor lookup under an invoice-only credential before the PDP and permits it under a broad one, on the same broad Mission`.
A token that fails the profile is answered 401 at the HTTP route, before the
PEP: `the Mission access-token profile is met before any claim is trusted (@spec runtime-oauth#token-validation, #825) > answers a token with no typ and a valid DPoP proof 401 on the holder's open MCP session, before the PEP: no evidence and no decision`.
The PEP carries the credential's authority and expiry to the PDP as
`context.credential` (`pep.ts:1771-1778`). The PDP enforces that authority as
its own bound, one whole entry at a time, embedded and over the remote
channel, and refuses a missing or unreadable carrier or a passed expiry
`credential_invalid`, never falling back to the Mission
(`services/pdp/src/evaluate.ts:1056-1071`, `:1572-1599`):
`the PDP enforces the credential bound independently (@spec runtime#input-authority, D312) > refuses an action the allowing Mission and policy permit but the narrower credential omits`,
`credential facts the PDP cannot use refuse credential_invalid (@spec authzen#pdp-request rule 6) > refuses a credential whose expiry has passed or cannot be read` and
`Remote Decision Channel (@spec runtime#decision-channel) > enforces the credential bound at the remote PDP: an allowing Mission and policy never override a narrower credential (@spec runtime#input-authority, #825 PR 2b)`.
Decision Evidence names the bound that refused (`authority_bound`, D348). The
Mission-bound path does not read `scope`. The token-authority gate is met for
this target (D411). Introspection reads a token with the resource's own
profile reader and the same negative vectors before projecting its authority
(D402; [provider-integration-port.md](provider-integration-port.md) §3.8),
for paths that consume it; this target's PEP validates tokens and DPoP
locally and reads Mission state from the committed kernel.

**Independently administered Resource policy:** met for this target
(#828 closed, D436). The decision
point binds a `ResourcePolicy` that `evaluate()` requires (it throws without
one, and `createDecisionPoint` refuses construction) and asks after every
Mission-authority gate, with the verified subject and its issuer, the
authenticated client, the action and every target, and nothing derived from
the Mission (step 6b, `services/pdp/src/evaluate.ts`). A refusal denies
`resource_policy` with Decision Evidence; a policy that cannot answer yields
no decision, and the PEP refuses `pdp_unreachable`:
`independent Resource policy in the decision (@spec runtime#input-resource-policy, #828) > truth table: permits only when both Mission authority and Resource policy permit; either refusing denies` and
`the resource enforces an independent Resource-policy refusal (@spec runtime#input-resource-policy, #828) > a policy refusal of a keyed write leaves no effect: no schedule, no reservation, no ledger entry, no Execution Evidence`.
The policy is stored OpenFGA entitlements (`authorized_reader`,
`authorized_payer`) disjoint from the Mission-context relations, read with no
contextual tuples at `HIGHER_CONSISTENCY` for principals authenticated under
the stack's issuer ([fga-hygiene.md](fga-hygiene.md)). Its owner is the
deployment's OpenFGA administrator, who changes it with `pnpm resource-policy`
(`FgaDomainAdmin`, attached to the configured store, never creating one):
`pnpm resource-policy administers the stored entitlements (@spec runtime#input-resource-policy, #828) > attaches to the configured store and model and never bootstraps one; without both ids it refuses before connecting`.
The Operation Profile (`payments-runtime-profile-v16`) declares its owner,
principals (subject and client), relations, tenant, freshness (current as of the decision, separate from
Mission-state freshness) and failure behavior; the Enforcement Scope
Statement's baseline has no Resource-policy member, and the runtime profile
is the delta over it that carries the declaration. `composeStack` attaches
to a configured store and model, or, as a development operation, bootstraps
one and provisions `config/seed/resource-policy.json`:
[FGA] `independent Resource policy against OpenFGA (@spec runtime#input-resource-policy, #828) > a stored entitlement permits; an external revocation of only that entitlement denies resource_policy on the next decision with signed evidence; restoring it permits`.
A collection read names every vendor it returns: an unconstrained
`list_invoices` names each vendor the payments store holds invoices for,
binds that set into its parameter digest and its result, and is refused
whole when the policy refuses any one vendor (the Operation Profile's List
form): `list_invoices names its actual targets to Resource policy and binds them (@spec runtime#input-resource-policy, runtime#read-binding, #828 step 5) > a policy refusing one vendor refuses the whole unconstrained read resource_policy with no result, while a read naming the other vendor permits`,
`list_invoices names its actual targets to Resource policy and binds them (@spec runtime#input-resource-policy, runtime#read-binding, #828 step 5) > an invoice for a vendor the decision never named is never returned: before the last check it is a parameter mismatch, after it the bound filter drops it` and
[FGA] `the deployment's OpenFGA Resource policy at the resource (@spec runtime#input-resource-policy, #828) > an unconstrained list names every invoice vendor to the stored policy: revoking only one vendor's entitlement refuses the whole read resource_policy, a read of the other vendor still permits, and restoring it permits both, the same over both channels (#828 step 5)`.
On the assembled target, an AS-issued, DPoP-bound read over HTTP MCP is
refused `resource_policy` with no effect once the administrator revokes
only that entitlement, permitted once it is restored, and a revocation
made before a restart still refuses after the launcher attaches to the
same store, in both PDP modes:
[FGA] `the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828) > an AS-issued DPoP-bound read permits; the administrator's revocation of only Alice's acme entitlement refuses the next read resource_policy with no effect; restoring it permits; and after a restart attached to the same store a revocation made before it still refuses until restored (co-resident)` and
[FGA] `the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828) > an AS-issued DPoP-bound read permits; the administrator's revocation of only Alice's acme entitlement refuses the next read resource_policy with no effect; restoring it permits; and after a restart attached to the same store a revocation made before it still refuses until restored (remote)`.
The authenticated client and the tenant are policy dimensions (D429): the
client must hold `authorized_client` on every target, and an entitlement
counts only for a member of the vendor's tenant. Another client, a revoked
client entitlement and the same subject outside the vendor's tenant each
refuse, and restoring each permits:
`the client dimension (D429): the authenticated client must hold authorized_client on every target; a refused client entitlement refuses though the subject's holds, and no client or a client under another issuer refuses without a check`,
[FGA] `independent Resource policy against OpenFGA (@spec runtime#input-resource-policy, #828) > the client and the tenant are policy dimensions (D429): another client, a revoked client entitlement, and the same subject outside the vendor's tenant each deny resource_policy; restoring each permits`,
[FGA] `the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828) > an AS-issued DPoP-bound read is refused resource_policy with no effect once the administrator revokes only its client's entitlement on acme, the subject's unchanged, and permitted once it is restored (co-resident) (D429)` and
[FGA] `the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828) > an AS-issued DPoP-bound read is refused resource_policy with no effect once the administrator revokes only its client's entitlement on acme, the subject's unchanged, and permitted once it is restored (remote) (D429)`.
A target that does not exist is never attributed to the policy: a
`lookup_vendor` naming a vendor the store does not hold is refused
`unknown_vendor` before any decision request or policy query, with a signed
`target_unresolvable` Refusal Record and no result, whether or not the
credential and the Mission name that vendor, while a stored vendor reaches
the PDP and the policy as `vendor:<id>` (#1251, D484):
`lookup_vendor refuses a vendor the store does not hold before any decision (@spec runtime-evidence#pre-decision-refusal, authzen#failure-condition-coverage, #1251, D484) > a vendor the store does not hold is refused unknown_vendor: no PDP request, no policy query, no Decision Evidence, no result and a verifiable signed target_unresolvable refusal, the same over both channels`,
`lookup_vendor refuses a vendor the store does not hold before any decision (@spec runtime-evidence#pre-decision-refusal, authzen#failure-condition-coverage, #1251, D484) > a Mission and a credential that name the vendor do not bypass the refusal, the same over both channels`,
`lookup_vendor refuses a vendor the store does not hold before any decision (@spec runtime-evidence#pre-decision-refusal, authzen#failure-condition-coverage, #1251, D484) > a stored vendor under the same Missions and credentials reaches the PDP and the policy as vendor:<id>, which still decide it, the same over both channels` and, over the resource's HTTP endpoint with DPoP,
`lookup_vendor refuses a vendor the store does not hold at the resource's HTTP endpoint, before any decision (@spec runtime-evidence#pre-decision-refusal, authzen#failure-condition-coverage, #1251, D484) > refuses a vendor the store does not hold unknown_vendor over HTTP with DPoP: no PDP request, no policy query, no Decision Evidence, no result and a verifiable signed target_unresolvable refusal; a stored vendor on the same session reaches the PDP and the policy as vendor:<id> and permits` and
`lookup_vendor refuses a vendor the store does not hold at the resource's HTTP endpoint, before any decision (@spec runtime-evidence#pre-decision-refusal, authzen#failure-condition-coverage, #1251, D484) > a Mission and a presented credential that name the vendor do not bypass the refusal over HTTP with DPoP, and a stored vendor they name permits`.
Disclosed, not an acceptance gap (#828 closed, D436): the live witnesses run
only in CI.

Deployment-administered gates that do exist: the action-bound approval for
`payments:remittance.send` (§3), the action-to-relation map (`out_of_authority`,
`services/pdp/src/policy.ts:19-31`), and the idempotency claim
(`duplicate_suppressed`, `idempotency_conflict`).

## 6. Evidence

| Record | Emitter | When |
|---|---|---|
| Decision Evidence | PDP, role `pdp`, kid `pdp-decision-evidence`, key generated per boot (`stack.ts:825`) | every decision, permit or deny; a retransmission returns the stored record (`evaluate.ts:797-801`) |
| Refusal Record | PEP, role `pep` | every refusal before a PDP decision (`pep.ts:2452-2513`) |
| Execution Evidence, `suppressed` | PEP, role `pep` | every post-permit failure (`suppressExecution`, `pep.ts:2204-2247`), and a keyed write whose retry returns the stored result (`operation_already_claimed`) |
| Execution Evidence, `completed` | role `executor` | the transaction tier after the connector commits (`server.ts:1835-1868`), and reconciliation from the connector ledger |
| Execution Evidence, `completed` | PEP, role `pep` | a read or reversible write the PEP releases, before the caller learns the outcome (`completeExecution`, #1640) |

- **Verification.** The PEP verifies Decision Evidence (byte equality, signature, emitter-bound kid, role, audience) and retains it verbatim; a permit whose record fails is refused `decision_evidence_unverifiable` (`pep.ts:1889-1901`): `a permit the PDP did not evidence is refused, never executed (#741) > refuses the action when the decision carries no Decision Evidence`. A denial whose record fails still stands, still runs its obligations and carries `evidence_gap: "decision_evidence_unverifiable"`, since the authenticated decision response, not the evidence, carries them; a response that fails channel authentication runs none (D770 ruling 6): `the PEP performs a notification obligation before release on a permit, and on a denial, at the resource's HTTP endpoint (@spec authzen#obligation-processing, authzen#obligations, #1640) > a denial whose Decision Evidence does not verify over HTTP with DPoP still stands and still transmits its notification, and the response says its evidence is missing: nothing is scheduled and no evidence is retained or recorded`.
- **Outcomes** are `completed`, `failed` and `suppressed` (`services/mcp-payments/src/evidence.ts:213`). Nothing emits `failed`. An unknown outcome is not an Execution Evidence outcome; it is the PDP claim state `indeterminate`.
- **Completed reads and reversible writes.** Every permit's final disposition is one Execution Evidence record (#1640, D744 ruling 2). A read or reversible write the PEP releases records `completed` under the `pep` role; no evidence capacity is reserved before it, which stays the transaction tier's requirement. A record that cannot be written after one retry returns no protected result (D770 ruling 4): a read or a hold, which disclosed nothing, is refused `evidence_unavailable` and its disposition recorded `suppressed` where the evidence path still accepts one; a keyed write whose local transaction committed reports `gap: "emission_failed"` without its result, and a retry under its key retrieves it. The reconciler joins only the executor's `completed` records to connector effects, so a local effect raises no orphan alert: `every consequential permit's final disposition is one Execution Evidence record at the resource's HTTP endpoint (@spec authzen#execution-evidence-requirement, authzen#conformance, #1640) > a completed consequential read (get_invoice, list_invoices, lookup_vendor) over HTTP with DPoP releases its result with exactly one signed completed Execution Evidence record linked to the permit's evaluation` and its write siblings, and `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > never alerts a completed read or reversible write the PEP recorded: its effect is local, with no connector counterpart, while the executor's completed record of no effect still alerts (#1640)`.
- **Retention.** `EvidenceRetentionStore` is opened on the SQLite file `var/pep-evidence-retention.sqlite` (topology `stores.pepEvidenceRetention`, `openEvidenceRetentionStore`), single-writer and owned by the PEP location, with a 31,536,000 s window from the `policy.json` audit horizon and no capacity limit. Retained records and the PEP's per-emitter sequences survive a restart: `the composed stack's PEP evidence retention across a restart (@spec runtime-evidence#execution-evidence-object, runtime#record-integrity, #821) > a restarted stack reopens the PEP's retention file with the first boot's records, and the PEP's per-Mission sequence continues past the values they carry`. The published verification key sets are held apart (`DemoStack.evidenceKeySets`). With the evidence key files (§12) they are a durable file beside the retention file: each boot republishes the same keys, a regenerated file is refused at publication, and a record an earlier boot signed still verifies after a restart: `the composed stack's PEP evidence retention across a restart (@spec runtime-evidence#execution-evidence-object, runtime#record-integrity, #821) > verifies, after a restart, the Decision and Execution Evidence an earlier boot signed under durable evidence keys, and not under keys generated per boot (#831)`. With keys generated per boot (`MISSION_EPHEMERAL_EVIDENCE_KEYS=1`) the key sets are in memory, and a prior boot's records do not verify after a restart. A key's retirement anchor is not moved by records retained in the other store. Restart recovery with the keys kept is shown on a test file: `retention honors the declared audit window (@spec runtime-evidence#receipt-retention) > recovers the retained records, the emitter sequences and the key retirement metadata after a restart`.
- **Refusal reasons.** A Refusal Record's `denial_reason` comes from the closed set for its emitter's role. The PEP maps each diagnostic on its refusal path through `PRE_DECISION_DENIAL_REASON` (`pep.ts:1045-1089`), which is exhaustive over them, and `signedDenialReason` throws for anything else before the evidence store is called. The store also refuses a value outside the role's set before signing (`REFUSAL_DENIAL_REASONS`, `services/mcp-payments/src/evidence.ts`). An unmapped diagnostic therefore rejects enforcement with nothing signed or retained and no effect: `an unmapped refusal diagnostic is rejected before signing (@spec runtime-evidence#pre-decision-refusal, #1148, D379) > an unmapped diagnostic on the enforcement path rejects enforcement, with no signing call, no retained Refusal Record and no business effect`; the mapping's coverage and the store's refusal: `the PEP maps every Refusal Record diagnostic into the closed set (@spec runtime-evidence#pre-decision-refusal, #1148, D379) > the mapping covers exactly the Refusal Record path's diagnostics, and each maps to a value in the closed PEP set` and `the evidence store refuses a denial_reason outside the emitting role's closed set before signing (@spec runtime-evidence#pre-decision-refusal, #1148, D379) > a PEP record carrying a diagnostic or another role's value is refused unsigned, while every closed PEP value signs`.
- **Emission failure.** Each failure is either a refusal before any effect, which leaves no effect, or missing evidence after an effect, which is reported and never settled as if nothing happened. A PDP whose emitter throws releases the claim, and the PEP refuses `pdp_unreachable`: `evidence emission failures: a refusal before any effect, or a reported gap after one (#1104) > the PDP's Decision Evidence emitter throws: the claim is released, the PEP refuses pdp_unreachable, and nothing executes`. A Refusal Record emission that throws rejects `enforce`, and nothing is recorded or executed: `evidence emission failures: a refusal before any effect, or a reported gap after one (#1104) > a Refusal Record emission throws: the call rejects, nothing is recorded, and nothing executes`. When the permit's target no longer resolves at use, `suppressExecution` still emits: one suppressed record with `error` `target_drift`, the authorized digest kept and the effective digest absent, never copied or invented, and no Refusal Record (#786): `a permit whose effective parameters cannot be established at use (@spec runtime-evidence#execution-evidence-object, #786) > the invoice deleted after the decision: zero effects, one suppressed record with error target_drift, the authorized digest kept and the effective digest absent, and no Refusal Record`. It returns `gap: "emission_failed"` after one retry on the same execution identity: `evidence emission failures: a refusal before any effect, or a reported gap after one (#1104) > suppressExecution retries once on the same execution identity, returns emission_failed after a second failure, and never retains a disposition twice`. The `completed` write after a connector commit (`callTransactionTool`) retries once on the same execution identity. A second failure returns `ok: false` with `gap: "emission_failed"` and the committed `result`, never a `refusal_reason`, and leaves the operation `connector_committed` and the claim unsettled; the effect stands once, and neither a retry nor reconciliation repeats it: `evidence emission failures: a refusal before any effect, or a reported gap after one (#1104) > a completed write that fails once is retried on the same execution identity: one record, the claim settles completed, one effect` and `evidence emission failures: a refusal before any effect, or a reported gap after one (#1104) > a completed write that fails twice reports the gap: the effect stands once, the claim is not settled completed, and neither a retry nor reconciliation repeats the effect`. The running reconciler later settles that claim `completed` from the connector ledger, with no second effect (§7), under the attempt's own `execution_id` and `attempted_at`, read from its pre-effect record (#821): `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > missing evidence after an effect: the late completed record from the ledger is the redeeming attempt's own, under its execution_id and attempted_at (#821)`. A transaction-tier refusal whose `suppressed` record cannot be written still refuses and adds `gap: "emission_failed"` beside its `refusal_reason`, and each such gap, and the completed-record gap above, raises one `evidence_emission_failed` operator alert (#821): `a transaction-tier disposition record that cannot be written is surfaced, never dropped (@spec runtime-evidence#execution-evidence-object, #821) > a refusal after the permit whose suppressed record cannot be written still refuses, says the record is missing, and alerts the operator once; nothing executes` and `a transaction-tier disposition record that cannot be written is surfaced, never dropped (@spec runtime-evidence#execution-evidence-object, #821) > the same holds at a reverification refusal and at a failed attempt write: each refusal carries the gap and one alert, and nothing executes`. The read and reversible-write paths still drop a failed suppression's result; only the transaction tier surfaces it.

- **Boundary identifier.** Every record's `audience` is the enforcement
  boundary the PEP establishes from the Enforcement Scope Statement, never
  an `aud` value, and each emitter signs only under a key the statement
  authorizes for that boundary. Changing the identifier, and verifying
  records from before the change, follow
  [boundary-identifier-change.md](boundary-identifier-change.md) (#853).

### Required records and the local accountability minimum (#821, D814)

Runtime's local accountability minimum, mapped onto this composition. No
portable export, transparency registration, Mission Mandate or selective
disclosure is part of this target; no relying party here needs them.

Every record this composition requires. Integrity is the statement's
`record_integrity_mechanism` ("emitter-signed append-only runtime evidence"):
each record carries its own `evidence_envelope` JWS. A sequence is per
(Mission, emitter, role) and is absent where no Mission is established.

| Record | Producer | Integrity | Sequence | Durable before the effect | Individually signed | Retention |
|---|---|---|---|---|---|---|
| Decision Evidence | PDP, role `pdp`, kid `pdp-decision-evidence` | `evidence_envelope` | in the PDP claim file, each value committed before the record is signed; a signing failure leaves a gap | retained by the PEP in its retention file before redemption; a write that fails rejects the call and nothing executes; a claimed permit's decision is also in the claim file (`decision_json`) | yes | PEP retention file, audit horizon; the PDP keeps no copy of its own records |
| Refusal Record, PEP | PEP, role `pep` | `evidence_envelope` | PEP retention file | no effect follows | yes | PEP retention file |
| Refusal Record, PDP (pre-evaluation) | PDP, role `pdp` | `evidence_envelope` | none: no Mission is established | no effect follows | yes | the PEP's retention file, through the stack's `retain` hook: not producer-owned storage |
| Execution Evidence, `suppressed` | PEP, role `pep` | `evidence_envelope` | PEP retention file | no effect follows; a record that cannot be written is reported, never dropped, on the transaction tier | yes | PEP retention file |
| Execution Evidence, `completed`, read or reversible write | PEP, role `pep` | `evidence_envelope` | PEP retention file | no pre-effect record: written after the local effect and before the result returns (D744 ruling 2) | yes | PEP retention file |
| Execution Evidence, `completed`, transaction tier | executor, role `executor` | `evidence_envelope` | PEP retention file | the attempt record below precedes the effect; the record follows it, or comes late from reconciliation under the attempt's identity | yes | PEP retention file |
| Pre-effect attempt record | PEP, transaction tier (`irreversible_action`, `external_commitment`) | none: local operation identity, never presented to a verifier | none | yes: `execution_id`, `op_key`, `evaluation_id` and the retained Decision Evidence's id and digest, committed after redemption and before the final permit and lease checks; a write that fails refuses `evidence_unavailable` with no effect | no | write-reservation file, never swept |

| Element | This composition | Status |
|---|---|---|
| Mandatory records | the table above | met |
| Authenticated producers | each record is signed by its own emitter under a key the Enforcement Scope Statement authorizes for the boundary; keys are generated per boot (#831) | met; key history across restarts is #831's |
| Stable correlation | `evaluation_id`, the decision identifier, `execution_id` and the Mission reference join a decision to its execution; a late record reuses the attempt's `execution_id` | met |
| Durable producer-owned storage | the PEP's retention file, the PEP's write-reservation file (attempt records) and the PDP claim file (sequences, claimed decisions) | met for PEP-side records; the PDP keeps its sequence and its claimed decisions, not a copy of every Decision Evidence it emits, which the PEP retains |
| Integrity protection | each record is an individually signed evidence envelope | met within a boot; a prior boot's records do not verify after a restart until #831 |
| Retention and access controls | a 31,536,000 s window from the audit horizon; records are read only through the stores; access control and encryption at rest are the deployment's storage mechanism | met |
| Recoverable per-emitter sequencing | the PDP's sequence in its claim file, the PEP's and executor's in the retention file; replicas are excluded (one PDP, one PEP) | met |

Cost per action (#288). `pnpm measure:evidence` (`demo/src/measure-evidence.ts`)
composes the stack in process on fresh store files, with only the OpenFGA
client stubbed, and prints what one action of each path added. Bytes are the
logical size of the stored JSON, not file pages:

| Action | Outcome | Records added | Record bytes | Signing operations | Attempt records | Attempt bytes |
|---|---|---|---|---|---|---|
| read (`get_invoice`) | completed | decision, execution | 5144 | 2 | 0 | 0 |
| wire (`execute_wire_transfer`) | completed | decision, execution | 6468 | 2 | 1 | 473 |
| the same wire under a new key | refused `permit_consumed` after the permit | decision, execution | 6437 | 2 | 0 | 0 |

- **Signing.** Two ES256 signatures per action, the PDP's and the PEP's or executor's, each synchronous at emission. Each Decision Evidence also commits one sequence row in the PDP claim file, and a claimed permit's decision is stored there with its record as well (not counted above).
- **Retention.** At the mean above, about 6.2 kB per action, 1,000 actions a day held for the 31,536,000 s window is about 2.25 GB of record bytes. Attempt records are never swept.
- **Key history.** 4 published keys at 1 key-set location, 734 bytes. `pnpm measure:evidence` runs on keys generated per boot and held in memory; with the evidence key files the key sets are durable (§7).
- **Export backlog.** None: nothing is exported or registered asynchronously.

Around the effect:

- **Before the effect.** The PEP retains the permit's Decision Evidence before redemption, and the transaction tier commits the attempt record ahead of its final permit and lease checks, so a slow write is followed by those checks, never by the effect. The `txn` consumption cannot move ahead of the checks, so the permit and the lease are compared again, synchronously, immediately before the connector call (#1709 review): `nothing slow sits between the last check and the effect (@spec runtime#execution-reverification, runtime#evidence, #821 review) > a slow attempt write cannot release an effect after the lease: the clock passes the lease inside the write, and the action is refused permit_expired with zero effects and a suppressed disposition` and `nothing slow sits between the last check and the effect (@spec runtime#execution-reverification, runtime#evidence, #821 review) > time that passes after the last awaited check still releases nothing: the permit and the lease are compared again, synchronously, before the connector call`. The record itself: `the transaction tier records each attempt before its effect (@spec runtime#evidence pre-effect durability, #821) > before the connector commits, the attempt's operation identity and its retained Decision Evidence are recorded in the PEP's durable file, and a reopened file still names them`.
- **A storage failure before execution prevents the effect.** A retention write that fails rejects the call before redemption, and an attempt write that fails refuses `evidence_unavailable`; neither reaches the connector: `evidence emission failures: a refusal before any effect, or a reported gap after one (#1104) > a storage failure retaining the permit's Decision Evidence before execution prevents the effect: the wire never reaches the connector (@spec runtime#evidence, #821)` and `the transaction tier records each attempt before its effect (@spec runtime#evidence pre-effect durability, #821) > an attempt record that cannot be written prevents the effect: the action is refused, nothing reaches the connector, and the disposition is recorded suppressed`.
- **A crash before the outcome is recorded.** In process, the reconciler records the outcome the ledger shows under the attempt's own identity. Across an abrupt exit, witnessed with SIGKILL at a barrier the PEP's process reports (#1709 review), the attempt's `execution_id`, `op_key`, `evaluation_id` and retained Decision Evidence survive, no outcome is recorded, the claim closes `indeterminate` at its window with the declared alert, a retry under the same key executes nothing, and neither the PDP nor the PEP reissues a sequence value: `the crash boundary around a transaction-tier effect, across SIGKILL (@spec runtime#evidence, #821) > killed after pre-effect persistence and before the effect: the attempt's identifiers and Decision Evidence survive, no outcome is invented, and nothing executes on reconciliation or a retry` and `the crash boundary around a transaction-tier effect, across SIGKILL (@spec runtime#evidence, #821) > killed after the effect and before outcome retention: the attempt's identifiers survive, the outcome stays undetermined rather than decided from an empty ledger, and nothing executes again`. This is process-crash evidence, not power-loss evidence (§7).
- **Asynchronous work.** Signing is synchronous at emission, and nothing is exported or registered.

## 7. Persistence and restart

No transaction spans two stores. The transaction tier writes redemption, then
the connector effect, then evidence, then claim settlement.

| Store | Backing as shipped | Atomic unit | Restart |
|---|---|---|---|
| PDP idempotency claims and Decision Evidence sequences | SQLite file `var/pdp-idempotency-claims.sqlite`, exclusive lock, WAL, `synchronous=FULL` (`stack.ts:836-849`) | lookup and insert in one transaction; the decision is persisted before the response; a Decision Evidence sequence position is committed before its record is signed (#821) | a prior boot's `permit_issued` becomes `unresolved`; an unpersisted `claimed` is adoptable; `unresolved` closes `indeterminate` at `valid_until` plus 30 s plus PT15M, raises the declared operator alert and is never purged; each per-Mission Decision Evidence sequence continues past its last committed position. The sequences table moves the file's schema from version 2 to 3, and an older build refuses the upgraded file (#821). The budget counters, reservations and transitions (#816) move it to version 4 and the retained conflicting settlements (#816, D877) to version 5; budget tables stay empty unless a deployment claims `budget_metering`: the shared demo composition with the AS claims it from `config/standing-payment.json`, and this target does not. A claim that carries budget reservations is never purged by time, and neither are its reservations. That is a scaling limit: the file grows by one claim and its reservations per metered payment, and every sweep still scans the claims table, although it loads only the rows it can still change |
| PEP write reservations | SQLite file `var/pep-write-reservations.sqlite` (`stack.ts:897-902`) | reservation, effect and completion in one transaction; a single-use permit's consumed identifier is one insert on the unkeyed path and on a keyed retrieval, and joins that transaction on keyed admission | survives; completed rows read absent after P7D; a consumed identifier is kept until its permit's `valid_until` plus 30 s (`CONSUMED_PERMIT_RETENTION_MARGIN_MS`), which realizes the published `permit_acceptance_window` posture: the PEP accepts a permit only until `valid_until` on its own clock, with no skew; the declared reconciler runs `sweep()` and `sweepConsumedPermits()` on every run. The transaction tier's pre-effect attempt records (#821) are one insert each, committed before the connector effect, and are never swept; they move the file's schema from version 2 to 3, and an older build refuses the upgraded file |
| PEP evidence retention | SQLite file `var/pep-evidence-retention.sqlite`, exclusive lock, WAL, `synchronous=FULL` (#821) | one record insert, with its key's retirement anchor, in one transaction; one sequence allocation in one transaction | retained records and per-emitter sequences survive; with the evidence key files the published key sets survive too, in a durable file beside the retention file, so a prior boot's records verify after the restart; with keys generated per boot they are in memory and regenerated, and a prior boot's records do not verify (#831) |
| `TransactionEngine` | in memory (`services/mcp-payments/src/transaction.ts:41`) | redemption is three statements, not one transaction | lost, with every redemption record. Every process reuses the constant epoch `demo-epoch` (`demo/src/stack.ts:1055`), so D39's prior-epoch rejection (`transaction.ts:60-61`) never fires: a restarted engine has no record of earlier redemptions. The PEP's `instanceEpoch` is also `demo-epoch` (`stack.ts:1092`) and is never read |
| Connectors, txn stores | in memory. The connector ledger is the simulated external resource, and its idempotency table is lost with it, so nothing re-presents an operation under the same key after a restart (#821) | one insert per operation key; atomic first use of a `txn` | lost: a transaction token issued before a restart still verifies under a key ring, and the gate refuses it (`invalid_token`) because its pending operation is gone (`txn_unknown`): `the as-native launcher in process, OpenFGA client stubbed (D332) > refuses, after a restart on the same key ring with the kernel and the pending operations in memory, a pre-restart Mission-bound token unknown_mission and a pre-restart transaction token txn_unknown, before any decision and with no effect (#1337)` |
| Payments store, DPoP replay cache, actor records | in memory, seeded per boot | none | lost or reseeded |
| Mission kernel (Mission records, lifecycle events, the continuation tables and, under `MISSION_REQUEST_INTAKE=1`, the `mission-request-provenance` replay pairs and acceptance records, #1963) and the provider's grants, codes, pushed requests and refresh tokens | in memory by default; `MISSION_KERNEL_STORE` keeps the kernel in a file, WAL with `synchronous=FULL` on every open (normal locking; exclusive under a recovery witness; #1684), with a key ring (§12). The provider uses oidc-provider's memory adapter (`provider-integration-port.md` §1) | the floor's; a replay reservation is one insert, unique on the pair | without the kernel file, lost: no Mission, grant or refresh token survives (`control-plane-deployment.md`, Restart inventory); with it, the Missions, the committed replay pairs and the acceptance records survive, and the provider's grants, codes, pushed requests and refresh tokens do not (§12) |
| AS signing keys (`as-token`, `as-status`, `as-txn`, `as-continuation`) | a key ring file named by `MISSION_KEY_RING`, or generated per boot under `MISSION_EPHEMERAL_KEYS=1`; the launcher refuses neither or both (§12) | none | kept with a ring, which holds each role's generations through rotation, retirement and compromise (§12); regenerated otherwise. Consumers using `IssuerKeys`, the Signals receiver's Status resynchronization among them (#1810), hold `/jwks` within the freshness it declares (#831) |
| Evidence keys (the PEP's `ephemeral-pep`, `ephemeral-executor` and `ephemeral-receipt_issuer`, the PDP's `pdp-decision-evidence`) | two evidence key files named by `MISSION_PEP_EVIDENCE_KEYS` and `MISSION_PDP_EVIDENCE_KEYS`, or generated per boot under `MISSION_EPHEMERAL_EVIDENCE_KEYS=1`; the launcher refuses neither or both (§12) | none | kept with the files, so records an earlier boot signed still verify; regenerated otherwise, and they stop verifying (#831) |
| RAS single-use ID-JAG claims | in memory by default; a SQLite file named by `MISSION_RAS_REDEMPTIONS`, exclusive lock, WAL, `synchronous=FULL`, required with a key ring (§12, #1767) | one claim insert, keyed by issuer and `jti`, before the local token is minted | without the file, lost: an ID-JAG whose signing key survives the restart redeems again; with it, each claim is kept until the grant's `exp` plus 300 s |
| Other keys (the PEP's `rs-txn`, client keys) | generated per boot under fixed kids (`channel-key-matrix.md`) | none | regenerated (#831) |

Witnesses for the durable stores:
`PDP idempotency claim (@spec runtime#idempotency, #917) > crash boundaries and restart > a persisted permit is unknown after restart: suppressed, never returned, never fresh`
and
`the composed stack's PDP keeps its Decision Evidence counters in its claim file (@spec runtime-evidence#decision-evidence-object, runtime#record-integrity, #821) > a PDP restarted on the shipped stack's claim file continues a Mission's Decision Evidence sequence where the stack left it`
and
`the composed stack's PEP evidence retention across a restart (@spec runtime-evidence#execution-evidence-object, runtime#record-integrity, #821) > a restarted stack reopens the PEP's retention file with the first boot's records, and the PEP's per-Mission sequence continues past the values they carry`
and
`the transaction tier records each attempt before its effect (@spec runtime#evidence pre-effect durability, #821) > before the connector commits, the attempt's operation identity and its retained Decision Evidence are recorded in the PEP's durable file, and a reopened file still names them`
and
`the PEP's reservation and retention for keyed reversible writes (@spec runtime#idempotency, #918) > the persisted store reopens with the record > a key scheduled before the store closed resolves against its record from a new server on the same file`,
and
`single-use permits on the unkeyed write path (@spec runtime#single-use-identifiers, #1080) > the consumed record survives a store reopen: a new server on the same file refuses the replay permit_consumed with no hold`.

**Upgrading a transaction-workflow store file (#249).** This target keeps
the Transaction Authorization Server's pending workflows in memory
(`newTxnWorkflows`). A deployment that passes a file store
(`TxnAuthorizationOptions.store`, `new TxnWorkflowStore({ file })`) upgrades
it in place when the file is opened: the store adds the nullable
`profile_version` column once, in an immediate transaction, and a later open
changes nothing. Nothing is backfilled. A workflow admitted before the
upgrade was pinned on the challenge's `iss` and the entry's `type`, and keeps
no recorded version. To let such a workflow complete, retain the Operation
Profile that pair resolved to under a version name and declare the binding:
`registry.retain(iss, profile).bindLegacyType(iss, type, version)`. Without
the declaration, its completion is refused `access_denied` and the workflow
becomes `denied`, so the client starts again with a new challenge. It is
never read under the resource's current version. Witnesses, against a file
created with the earlier schema:
`a workflow store file created before Operation Profile versions were recorded (@spec txn-authorization#resource-challenge, #249) > reopened by this store, the file admits a new workflow, which records the version it was admitted under`,
`a workflow store file created before Operation Profile versions were recorded (@spec txn-authorization#resource-challenge, #249) > an earlier pending workflow completes under the version declared for its resource and type, never under the current one`,
`a workflow store file created before Operation Profile versions were recorded (@spec txn-authorization#resource-challenge, #249) > an earlier pending workflow keeps no recorded version, and with no binding declared for its resource and type its completion is refused terminally, never read under the current version`
and
`a workflow store file created before Operation Profile versions were recorded (@spec txn-authorization#resource-challenge, #249) > reopening the upgraded file again changes nothing: one profile_version column, the earlier workflow still unversioned, a later one still versioned`
(`services/authorization-server/test/txn-endpoint.test.ts`).

Residuals:

- **The declared reconciler runs in the PEP process.** `OutcomeReconciler` (`services/mcp-payments/src/outcome-reconciler.ts`) is built from `outcome_reconciliation` and refuses a declaration naming another component. `composeStack` returns it stopped; `pnpm as-native` and `pnpm demo:serve` start it, once at boot and then every 300 s (a third of PT15M), and every close path stops it first. Each run settles this epoch's unresolved claims over the claim channel (`reconcileClaims`), alerts `completed` Execution Evidence with no committed connector effect and a committed effect still without evidence after the window, runs both reservation sweeps, and escalates a `reserved` row without executing it. A step that throws raises `reconciliation_failed`; the others still run. A claim whose reconciliation throws raises it naming that claim and stays unresolved for the next run, and the claims after it still settle. Evidence alone decides an outcome: a claim nothing establishes closes `indeterminate`, and the claim domain's `onIndeterminate` hook raises the declared alert once that transition commits. Each alert is one JSON line on stderr. Witnesses: `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > missing evidence after an effect, over the remote channel: the wire stands once, and a run inside the window settles the claim completed from the ledger, with exactly one ledger entry`, `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > a refusal before any effect: a permit proven unredeemed in this epoch settles failed, and a retry under its key executes nothing`, `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > one claim's failed reconciliation is isolated: a later claim proven unredeemed still settles failed in the same run, the failed claim stays unresolved and is escalated, and a later run settles it with no second effect (#1161 review)`, `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > an outcome nothing establishes stays open, closes indeterminate when its window closes, and raises the declared alert exactly once, never from a run's open list` and `the as-native launcher in process, OpenFGA client stubbed (D332) > starts the declared outcome reconciler at launch, a third of the PT15M window apart, and its first run raises no alert; close stops it before the claim domain closes, in co-resident and remote PDP mode`.
- **Budget reservations follow the reconciler's cadence (#816, D877 ruling 3).** These apply only where a deployment claims `budget_metering`: the shared demo composition with the AS does, from `config/standing-payment.json`, and this target does not.
  - **Cadence.** The reconciler runs at start and then every 300 s, a third of the PT15M window. The window bounds how long an unreported outcome stays unresolved before it closes `indeterminate`; a run every third of it gives each unresolved claim at least two attempts before then, at one claim listing per five minutes.
  - **What a run does to a reservation.** No run has a budget step of its own. Each run's claim listing sweeps the PDP's claim domain. A permit past its validity and lease becomes `unresolved`, and its reservation is held, raising `budget_reservation_held`. A claim the run cannot establish closes `indeterminate` at the window's end, raising `claim_indeterminate`. Witness: `the declared reconciler processes budget reservations at its real cadence (@spec metering#settlement-states, runtime#evidence, #816, D877 ruling 3) > runs at start and then every five minutes for PT15M: the run after a permit's lease elapses holds its reservation and raises budget_reservation_held once, the run after the window closes raises claim_indeterminate for an outcome it cannot establish, and the reservations stay held and charged indefinitely (@spec metering#settlement-states, runtime#evidence, #816, D830 ruling 7, D877 ruling 3)`.
  - **Unresolved reservations stay charged indefinitely** (D830 ruling 7). No run, restart, timeout, elapsed lease or closed window releases a held reservation. It leaves `held` only through:
    - the redeeming attempt's own `suppressed` record, received while its claim is still open, which releases it;
    - a `completed` record received while its claim is still open, or after another settlement applied (a conflicting `completed`), which commits it. Once the reconciliation window closes with nothing applied, the claim is `indeterminate`, and a `completed` record is refused `not_settleable_indeterminate`: it is not retained, and the reservation stays held;
    - an operator's reconciliation.
  - **A new key for an executed operation holds headroom.** A re-presentation under a new key that is refused before redemption (`permit_consumed`, or `operation_already_claimed` for a fresh permit) settles nothing, since its `suppressed` record names no redeeming attempt. Its reservation stays reserved, is held once its lease elapses, and stays charged until an operator reconciles it.
  - **An Expansion successor's re-presentation under the same key.** By the owner's ruling (D907) the Mission stays in the idempotency scope. A successor presenting the operation its predecessor executed, under the same key, therefore takes a new claim while continuing the same budget counters: its permit is fresh and reserves on both counters. The payments ledger's one-settlement-per-invoice rule is a separate duplicate guard, not lineage-wide idempotency. Within a process it refuses the wire `already_settled`, and that suppression from the redeeming attempt releases the duplicate reservation, leaving the amount committed once. Across a restart the shipped ledger is in memory (the restart bound below), so this guard does not hold there. Witness: `standing-payment dispatch metered end to end through the composed stack (@spec mission-template#standing-payment-exception, metering#aggregate-bounds, #813, #816) > refuses an expansion successor's re-presentation of a paid invoice under the instance's key with nothing wired twice: the successor's claim is its own, so a fresh permit reserves on both counters, the ledger refuses the wire already_settled, and that suppression releases the reservation, leaving the amount committed once (@spec metering#retry, metering#settlement-states, metering#capacity-across-missions, #816, D877)`.
  - **No operator reconciliation interface ships.** `IdempotencyClaimDomain.reconcileHeldReservation` has no caller outside tests. A held reservation therefore stays held, with its alert, until an operator acts through tooling of the deployment's own.
  - **Conflicting settlements.** A settlement record that conflicts with the one applied to its claim is retained, leaves the applied settlement unchanged, and raises `settlement_conflict` on the same alert path. The alarm is raised after the retaining transaction commits, so a crash between the two loses the alarm; the retained record survives in the claim file (`settlementConflicts`).
- **Restart is a stated bound.** The claim channel's requester epoch is `demo-epoch` plus a UUID drawn per process (`services/mcp-payments/src/redemption-status.ts:67`), not the engine's constant. Claim listing and reconciliation match that epoch exactly (`services/pdp/src/idempotency-claims.ts:674`, `:709`), so a restarted PEP cannot list or reconcile a prior process's claim, and a retry against its `permit_issued` claim is suppressed (`idempotency-claims.ts:471-482`): `the PDP idempotency claim through the executing PEP (@spec runtime#idempotency, #917) > refuses the retry when the redemption store cannot answer, or answers for another epoch`. The claim moves to `unresolved` once its lease elapses and closes `indeterminate` when the window closes (`idempotency-claims.ts:750-763`); its key stays refused. Single use across a restart rests on this persisted claim and the PEP's write reservations, not on the engine, whose redemption records are lost. Redemption records and the connector ledger are in memory, so no restarted process reconciles a prior process's claim, and the statement says so: `prior_process_outcomes: indeterminate_at_window_close` (`config/enforcement-scope.json`). The claim closes `indeterminate` at its window's end, swept by the restarted reconciler's own listing, and raises the declared alert: `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > missing evidence after an effect across a restart: the prior epoch's claim is never listed, closes indeterminate when its window closes with the declared alert, and the retry executes nothing` and, composed, `the composed stack's declared outcome reconciler (@spec runtime#evidence outcome reconciliation, #1103) > a prior process's unsettled claim raises one operator_alert JSON line on stderr when the restarted stack's reconciler runs past its window`. The prior process's pre-effect attempt record survives and names the operation, its outcome stays undetermined, and nothing reads the empty in-memory ledger as proof that no effect happened: `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > a prior process's attempt record survives a restart and leaves its operation undetermined: the empty ledger proves nothing, no record is fabricated, the claim closes indeterminate, and nothing executes again (#821)`. The restarted reconciler does not read prior attempt records; they are the operator's handle on the undetermined operation.
- **Standing-payment approvals disclose the budget's exposure, and a held reservation stays held (#813, #816, D830 ruling 7, D877).** This target neither enables `standing-payment-dispatch` nor claims `budget_metering` (§1); the shared demo composition with the AS does both, from `config/standing-payment.json`. This describes the approval side where a deployment enables them. The AS then refuses to start without a budget exposure port, and `composeStack` wires one onto the co-resident PDP's claim domain (`budgetCounter`). The consent page of a template designating a standing payment, and the expansion approval page of a successor in a standing-payment lineage, render to the authenticated Approver the budget's consumption to date (committed) and its outstanding reservations (reserved, and held pending reconciliation), as read at that rendering, in the unit the statement's `budget_metering` declares; no other viewer is shown or read them. The successor's page renders the dispatched instance's counter beside the shared one. The render revision commits those figures, so a change between rendering and decision refuses the decision (`approval_context_changed`). A reading that cannot be made, is not made synchronously, or is not three decimal totals in the declared currency and exponent withholds the consent or approval (503 `temporarily_unavailable`) rather than rendering none, and the request stays pending. A reservation the claim domain holds stays held, charged against both counters, indefinitely after the reconciliation window, with the declared alert: no operator reconciliation interface ships (`reconcileHeldReservation` has no caller outside tests). Every held amount is therefore in the figures an Approver sees, and a fresh consent or a raise never releases one. Witnesses: `budget exposure on the standing-payment template consent (@spec template#standing-payment-exception, metering#aggregate-bounds, #813, D877) > refuses a consent decision when the budget's consumption changed between its rendering and the decision, and approves the consent rendered again (@spec mission#approval-context-changes, #1586, #813, D877)`, `budget exposure on a standing-payment successor's approval (@spec template#instance-composition, metering#capacity-across-missions, #813, D877) > refuses a standing-payment successor approval when the budget counters cannot be read at the decision, approving nothing (@spec template#instance-composition, #813, D830 ruling 7)` and, composed, `standing-payment dispatch metered end to end through the composed stack (@spec mission-template#standing-payment-exception, metering#aggregate-bounds, #813, #816) > renders on a later template consent the budget's consumption to date that the composed stack's claim domain committed for an executed payment, through the AS's budget exposure port (@spec mission-template#standing-payment-exception, metering#aggregate-bounds, #813, #816, D877)` and `standing-payment dispatch metered end to end through the composed stack (@spec mission-template#standing-payment-exception, metering#aggregate-bounds, #813, #816) > renders on a standing-payment successor's approval page the dispatched instance's and the shared budget's committed, reserved and held totals as the composed stack's claim domain holds them after payments, through the AS's budget exposure port (@spec mission-template#instance-composition, metering#capacity-across-missions, metering#settlement-states, #813, #816, D877)`.
- **The operation key omits `idempotency_key`.** One redemption is allowed per Mission, action, phase and digest per process, so a new key for an unchanged invoice is refused `permit_consumed`: [FGA] `M5 transaction-assurance tier > a FRESH permit for an already-claimed operation is refused as operation_already_claimed and does not double-execute`. This target states it as a bound: a repeat is refused, never executed twice.
- **Assembled restart.** The launcher restarted on the same store files reopens the PEP's write reservations with the first boot's completed record and schedules afresh: [FGA] `the as-native target restarted on the same store files against a live OpenFGA (@spec runtime#idempotency, #253) > reopens the PEP's write reservations: a key scheduled before the restart is still recorded completed after it, and the restarted target schedules afresh (co-resident)`. That test runs with per-boot keys (`MISSION_EPHEMERAL_KEYS=1`), so no pre-restart token verifies after the restart. With a key ring a pre-restart access token still verifies, but no Mission survives, because the kernel runs in memory: the PEP's loader finds none and refuses `unknown_mission` before any decision (`pep.ts:1357`). That refusal is witnessed below the stack (§11, #1329); that a pre-restart Mission reaches it is code reading. A pre-restart transaction token also verifies, and is refused `txn_unknown`, because the txn stores holding its pending operation are in memory (above; code reading). Either way no retry under the same key crosses a restart. The ring itself is witnessed at the launcher: `the as-native launcher in process, OpenFGA client stubbed (D332) > signs with a configured key ring and says so; a ring for another issuer refuses before anything connects (#831)`. The PDP claim bound across a restart (a prior boot's claim is never listed and closes indeterminate at its window) and the transaction-token crash window stay witnessed at the unit level (above). #250, #831.

## 8. Claims, exclusions and residuals by action path

Claims apply per action path, never as a product-wide maximum. An
unsupported obligation is refused or its claim excluded.

| Action path | Claimed | Not claimed | Residuals and owners |
|---|---|---|---|
| Reads (`list_invoices`, `get_invoice`, `lookup_vendor`, `check_transfer`) | per-call decision on current Mission authority and state; per-action `vendors`; Execution Evidence for each permit's final disposition (#1640) | none | none: Resource policy (#828) is met (D436) |
| Keyed writes (`schedule_payment`, `cancel_scheduled_payment`) | per-action `max_amount` and `vendors`; PEP-reserved idempotency with a durable record, swept by the declared reconciler | resolving a `reserved` row: no tool produces one, and the reconciler escalates one without executing it | none |
| Prepare (`hold_transfer`) | per-call decision; phase binding; single-use permit redeemed once in the PEP's durable store | idempotency across separately authorized holds; any stored effect (the hold is a stub) | none: single-use enforcement, not a durable business hold (D317) |
| Transaction tier (`execute_wire_transfer`, `send_remittance_email`) | single-use permit, execution lease, PDP-held Exact claim, digest and phase binding, Execution Evidence; action-bound approval for remittance | restart recovery beyond the claim store, a stated bound (§7); transaction-grade resource witnesses; a failed commit predicate that retains the permit | #250, #817 |
| Every path | per-action limits only | any aggregate cap; compromise containment; unattended prohibited-class exception | excluded by D284; token authority (#825, D411) and Resource policy (#828, D436), both met for this target, are required, not excluded (§1) |

**High-consequence claims hold on the HTTP entry point only.** The HTTP
transport verifies a DPoP proof of possession; the in-process mediated
channel, which the demo agent uses, validates the token without one
([provider-integration-port.md](provider-integration-port.md) §5.1). A
high-consequence action on that channel runs on an unproven token.

**The aggregate-cap exclusion is enforced by refusal.** The issuer refuses an
Intent carrying a member it does not implement, such as `max_budget`, under
the closed-top-level rule (`validateMissionIntent`,
`services/authorization-server/src/kernel/intent.ts`):
`intent validation (@spec mission#submission-via-par) > rejects unknown top-level members (closed top level)`.
That test uses another member; no test names `max_budget`.

**Unmet obligations by owner:**

- Token authority (D411) and Resource policy (#828 closed, D436) are met for this target. High-risk approval rests on the upstream Approver login (#1320, D496), witnessed on the assembled target (§11, §12); D513 records #253's high-risk approval gate met.
- Acceptance pack (#253 step 3): #1105 is closed, so the pack runs on the launcher's composition (§10, §12); its AS capability set is D332's (§2). The request-time vectors, run to completion, emission failure and the write-reservation restart are witnessed on the assembled path; revoke during issuance is witnessed at the AS, below the stack, and the cases the release fence does not reach stay with #250 (§10).
- Disclosed residuals, no claim made: the launcher still constructs the cross-domain RAS and SaaS objects in process, unexposed (`provider-integration-port.md` §6 item 10; #253, pending #1331); the launcher wrappers have no tests (§12, #1330).
- Separated deployment: #1101's first slice demonstrates the separated configuration over PDP-owned signed Mission Status (§4, §10). PEP-forwarded observations, a remote PDP hop and an operator launcher stay with #1101; introspection is not selected.
- Also open: #831 (keys and verifier refresh), #250 (control-plane atomicity; the revoke-versus-issue cases the release fence does not reach), #1863 (approval record/code atomicity: the record commits with its authorization code; the file-backed crash residual is declared), #830 (identity changes apply at restart), #817 (resource-side execution capabilities), #773 (context-drift vectors, conditional).
- #917 and #918 are closed as implemented (D245, D247); their leftovers are resolved by #1103 and #1080.
- #826 is closed (D438): Approver and Subject stay separate identities, and the published approval-authentication floor (D425) is enforced. #916 is closed (D461): the approval decision's ordering and retry safety are accepted, and full record/code atomicity stayed #250's and is now #1863's.

## 9. Pinned adoption closure

Computed at `c5a485a24` from `family-manifest.json`: the start set, its
`adoption_requires` transitively, and each `requires_when` evaluated for this
deployment. Each revision is the draft's `conformance-manifest.json` pin
there, and each pinned draft's bytes there equal its bytes at that pin
(Resource Access is pinned at `29e209dcc`, byte-identical to its last change,
`c621d31d7`). Architecture and Security Model carry no pin; each is at
`git log -1 --format=%h -- <draft>.md`.

**Protocol core, relied on normatively:**

| Draft | Revision | Why |
|---|---|---|
| `draft-mcguinness-oauth-mission.md` (the OAuth binding) | `34b2da9f6` | the floor; Mission-bound issuance |
| `draft-mcguinness-oauth-mission-base.md` | `41bb2778b` | `adoption_requires` of the OAuth binding: Mission lifetime, grant lineage, and the Mission Record endpoint, its `DELETE` and the RFC 7009 refresh-token revocation on which the record policy relies (§2) |
| `draft-mcguinness-oauth-mission-resource-access.md` | `29e209dcc` | `mission_resource_access`, the statement's only entry type; Runtime OAuth requires it where the deployment maps that entry |
| `draft-mcguinness-mission-substrate.md` | `443822f0e` | `adoption_requires` of every runtime draft below |
| `draft-mcguinness-mission-runtime.md` | `84a4b1a09` | the runtime overlay |
| `draft-mcguinness-mission-runtime-oauth.md` | `44fc2a4d1` | Runtime OAuth credential validation; the runtime overlay requires it on the OAuth binding |
| `draft-mcguinness-mission-authzen.md` | `902428bf2` | the decision wire: Decision Base, Transaction Assurance, Runtime Evidence and ARAP; not Obligations, History or Batch |
| `draft-mcguinness-mission-runtime-evidence.md` | `9a9089c6b` | the portable Decision, Execution and Refusal objects; the AuthZEN profile requires it for the Runtime Evidence feature profile |
| `draft-mcguinness-mission-capability-binding.md` | `68d0babc9` | `config/catalog.json` sources every payments action, and the PDP refuses `capability_drift` |
| `draft-mcguinness-oauth-mission-status.md` | `a0e4a3dea` | the `revocation-propagation` capability is on: Revocation Propagation and the `mission_max_stale_seconds` it advertises; also the Effective Authority Set and the lifecycle states |
| `draft-mcguinness-oauth-mission-transaction-authorization.md` | `b7c28f65d` | the AS `transaction-authorization` capability is on (D332): the remittance approval's resource challenge, its redemption at the transaction endpoint and the transaction token |

**Required by the OAuth binding's adoption, no member advertised:**

| Draft | Revision |
|---|---|
| `draft-mcguinness-oauth-mission-intent.md` | `34b2da9f6` |
| `draft-mcguinness-oauth-mission-approval-ceremony.md` | `60629b021` |
| `draft-mcguinness-oauth-mission-commitments.md` | `41bb2778b` |
| `draft-mcguinness-oauth-mission-derivation.md` | `34b2da9f6` |
| `draft-mcguinness-oauth-mission-binding-profile.md` | `6007310c0` |

The target advertises no Mission request member, so a client reaches it in
legacy mode ([record-policy-migration.md](record-policy-migration.md),
AS-native target). These drafts are in the closure because the binding's
adoption requires them; the target advertises none of their members.

Status's Mission Status operation is not this co-located target's state
source (D293, §4), and its Lifecycle endpoint is not served (§2). The
separated configuration (§4) reads the signed Mission Status as its PDP's
state source (#1101), the AuthZEN profile's condition for requiring Status.

**Conditional, not triggered:**

| Draft | Revision | Why not |
|---|---|---|
| `draft-mcguinness-oauth-mission-cross-domain.md` | `537a4266e` | no projected credentials or decisions on this path |

No draft in the closure conditions on containment, discharge, Signals,
Status List, attenuation or the Mission Authority Server, so none is in it.

**Reader bundle, informative:** `draft-mcguinness-mission-architecture.md`
`23d5eed6a`, `draft-mcguinness-mission-control-plane.md` `dc3d3cc0f` (kept
informative as on the floor; adopting it would pull in Signals and Status),
and `draft-mcguinness-mission-security-model.md` `cda11a83c`.

**Deployed components beyond the drafts:** OpenFGA; the AuthZEN ARAP access
request profile through the in-process `AccessRequestService`; the floor's
RFC list (`issuance-only-deployment.md` §9), plus RFC 9728 for the resource
metadata that publishes the Enforcement Scope Statement and RFC 7009 for the
refresh-token revocation the record policy serves (§2).

## 10. Acceptance prerequisites

The assembled acceptance pack (#253 Sketch step 3) pins the assembled path's
revision and exercises each vector below. It runs on the `pnpm as-native`
composition (§12) and reaches the PEP only through the HTTP MCP endpoint at
the declared audience, never the in-process mediated channel (D315). One test
drives an AS-issued Mission-bound token with a DPoP proof over that endpoint
through `mcp-payments` and the real PDP: [FGA]
`the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > carries the AS-issued Mission-bound token with a valid DPoP proof through mcp-payments and the PDP to one permitted read`.

The request-time vectors are witnessed in that block at `9255239c`, and the
lifecycle vectors at `7d91c7d4`, against CI's pinned OpenFGA image.

Both required gates are met for this target: token authority (D411) and
Resource policy (#828, D436). High-risk approval rests on the upstream
Approver login (#1320, D496), witnessed on the assembled path below; D513
records that gate met.

| Vector | Existing witness | Gap |
|---|---|---|
| Valid request | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > carries the AS-issued Mission-bound token with a valid DPoP proof through mcp-payments and the PDP to one permitted read` (one permit on the declared audience and the PDP's Decision Evidence); below the stack: [FGA] `M4 core enforcement tier > scenario 2: happy path -- in-authority read permitted, Decision Evidence recorded` | |
| Narrowed token | at the PEP: `the credential authority bounds the action the PEP resolved (@spec runtime#input-authority, #825) > narrows by vendor independently of the Mission`; at the PDP: `the PDP enforces the credential bound independently (@spec runtime#input-authority, D312) > holds the credential's vendor constraint for one object and for every member of a collection` and `Remote Decision Channel (@spec runtime#decision-channel) > enforces the credential bound at the remote PDP: an allowing Mission and policy never override a narrower credential (@spec runtime#input-authority, #825 PR 2b)`; on the assembled path: [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses an unconsumed transaction token for any other tool, a read or a wire, as txn_action_mismatch, before a decision and with no effect (#253)` | the transaction token is the one credential this target issues narrower than its Mission (Token Exchange is off, §2) |
| Independent policy revocation | [FGA] `the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828) > an AS-issued DPoP-bound read permits; the administrator's revocation of only Alice's acme entitlement refuses the next read resource_policy with no effect; restoring it permits; and after a restart attached to the same store a revocation made before it still refuses until restored (co-resident)` and `the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828) > an AS-issued DPoP-bound read permits; the administrator's revocation of only Alice's acme entitlement refuses the next read resource_policy with no effect; restoring it permits; and after a restart attached to the same store a revocation made before it still refuses until restored (remote)` | none for revocation on the assembled path; client and tenant policy are witnessed too (D434), and #828 is closed (D436) |
| Stale or non-active Mission at admission and at each fresh commit-phase decision | the §4 refusal table; `compound-action phases (@spec runtime#compound-actions) > denies the fresh commit Decision when the Mission deactivates after prepare`; on the assembled path: [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses the next read mission_inactive once the record operator revokes the Mission at the Mission Record endpoint, with the PDP's deny Decision Evidence and no effect (#253)` and [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses the fresh commit decision mission_inactive when the Mission is revoked after a permitted preflight and prepare, and no wire exists (#253)` | stale state cannot arise on this target, whose source is the committed read inside each request (§4); the unit witnesses in §4 cover it |
| Run to completion after an earlier valid permit | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > runs an admitted wire to completion once when the Mission is revoked after its permit, with completed Execution Evidence, and refuses the next decision mission_inactive (#253)` (the revocation lands inside the PEP right after the permit); the lease bound: [FGA] `M5 transaction-assurance tier > an expired execution lease is refused as permit_expired, not as a parameter mismatch` | the lease and permit bounds need a controllable clock, which the assembled target has not, so they stay witnessed below the stack; no instantaneous revocation is implied (§4) |
| Parameter digest mismatch | [FGA] `M4 core enforcement tier > scenario 3: TOCTOU -- invoice mutated between decision and execute -> parameter_mismatch refusal` | |
| Permit replay | [FGA] `M5 transaction-assurance tier > the SAME evaluation identifier presented again is refused as permit_consumed, and the completed record stands` | |
| Phase mismatch | `compound-action phases (@spec runtime#compound-actions) > refuses a commit presenting check_transfer's preflight permit` | |
| Failed commit predicate with the permit retained | none | applies only to a connector that claims a commit-point predicate; none does at this revision (#817), so the guarantee stays excluded (§8) |

### Separated configuration acceptance (#1101, D1258)

The separated configuration (§4) runs in `demo/test/as-native-separated.test.ts`:
the AS in its own process, the PEP and PDP in the test's with no kernel,
Missions approved through the real flow (PAR, the Approver's upstream login,
the token endpoint, DPoP-bound) and requests over HTTP MCP with DPoP. One
controlled clock is kept in both processes, and Resource policy is stubbed:
these witnesses bear on the state source, and the co-located target's
witnesses above carry Resource policy. Witnessed at `a244464c`; seven guards
were disabled one at a time, each failing its witness. The PDP reads by the
signed `GET` since W2 slice 5, and each relayed case asserts that its read
reached the AS.

| #1101 acceptance | Witness | Bound or gap |
|---|---|---|
| A named configuration obtains Mission state over the selected surface, with no in-process kernel | `the separated AS-native configuration: its declared shape (#1101, D1258) > enables status beside the co-located target's capability set, which stays without it, and the AS serves and advertises signed Mission Status at its Mission Record endpoint`; `the separated AS-native configuration: its declared shape (#1101, D1258) > declares its state source with the PDP, and the composition holds no kernel`; `the separated AS-native configuration: the AS stops and starts (#1101) > with the AS down, a commit decision denies stale_state though the PEP's read is within its bounds, and an expired read refuses state_unavailable; restarted on its key ring and store, it reads again` | |
| Wrong issuer or Mission, unauthorized or unauthenticated source, invalid signed Status, malformed or missing state, unknown state, stale observation and unavailable source cannot authorize; no business effect; the evidence carrier | `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a Status answer for another Mission establishes no state: state_unavailable before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a Mission the AS does not hold is unknown_mission before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > an unauthenticated read (no endpoint token) establishes no state: state_unavailable before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a client the AS has not authorized to read this audience's Status (its record grant covers another audience) gets the not-found an unknown Mission gets: unknown_mission before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a client whose registration lists no client_credentials obtains no endpoint token: state_unavailable before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a key the AS never registered establishes no state: state_unavailable before any decision`; `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > establishes no state through a Status client the AS grants no provenance: the PDP's view must commit authority_hash, so state_unavailable before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a signed Status the AS never published a key for establishes no state: state_unavailable before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > an issuer answering unavailable or rate_limited establishes no state: state_unavailable before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a malformed answer establishes no state: state_unavailable before any decision`; `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a source slower than its deadline establishes no state: state_unavailable before any decision, within the deadline`; `the separated AS-native configuration: the AS stops and starts (#1101) > with the AS down, a commit decision denies stale_state though the PEP's read is within its bounds, and an expired read refuses state_unavailable; restarted on its key ring and store, it reads again` | resolver-level, below the stack: a response naming another issuer is refused though the issuer's own Status key signed it, since the expected issuer is the resolver's configuration (`MissionStatusResolver: a response that does not verify establishes nothing (@spec status#mission-status-response) > refuses a response naming another issuer throughout, though the issuer's own Status key signed it: the expected issuer is the resolver's configuration, never the response's (@spec status#mission-status, #1724 D5)`, on `status.response.consumer-issuer-binding`); a missing, malformed or unknown state in a verified response is refused (`MissionStatusResolver: a response that does not verify establishes nothing (@spec status#mission-status-response) > refuses a missing, malformed or unknown state`). Across the process boundary, the malformed witness is a body that is not a signed response |
| Status caches keep source freshness and cannot mint a permit past the signed valid-through or a tighter bound | `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > permits a read on the signed Status view: the PEP forwards no observation, the decision commits the AS's state, and the permit ends inside the signed window`; `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > relies on a cached read at its signed observation point, never re-stamped, and caps every permit on it at the same signed bound`; `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > ages each observation against its action class's window, apart from the signed bound: past a 20 s read window the PDP reads again though the signed 60 s window has not passed (test statement)` | the class window is shortened in a test statement, since no shipped non-commit class is shorter than the signed window |
| Introspection, if selected | not selected for this configuration | introspection keeps its existing purposes |
| Revocation and suspension observed within the declared bound; a fresh commit-phase decision refuses after prepare | `the separated AS-native configuration: revocation and suspension at the AS (#1101) > observes a revocation by the record DELETE within the signed bound: relied on until its fresh_until, then mission_inactive`; `the separated AS-native configuration: revocation and suspension at the AS (#1101) > observes a suspension the same way: then mission_inactive`; `the separated AS-native configuration: revocation and suspension at the AS (#1101) > refuses the commit of a Mission revoked after its prepare: the commit-phase decision reads the AS now, and nothing executes` | suspension is applied through the harness (§4); run to completion is unchanged (§4) |
| PDP placement follows its declared ownership with no silent fallback | `the separated AS-native configuration: its declared shape (#1101, D1258) > refuses an undeclared placement at load and a remote PDP hop at composition, before anything connects`; `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > permits a read on the signed Status view: the PEP forwards no observation, the decision commits the AS's state, and the permit ends inside the signed window`; `the separated AS-native configuration: the AS stops and starts (#1101) > with the AS down, a commit decision denies stale_state though the PEP's read is within its bounds, and an expired read refuses state_unavailable; restarted on its key ring and store, it reads again` | PEP-forwarded observations stay with #1101 |
| Source timeout, restart and expired caches; observation freshness apart from authority-view freshness | `the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101) > a source slower than its deadline establishes no state: state_unavailable before any decision, within the deadline`; `the separated AS-native configuration: the AS stops and starts (#1101) > with the AS down, a commit decision denies stale_state though the PEP's read is within its bounds, and an expired read refuses state_unavailable; restarted on its key ring and store, it reads again`; `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > ages each observation against its action class's window, apart from the signed bound: past a 20 s read window the PDP reads again though the signed 60 s window has not passed (test statement)`; `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > decides over the Status response's audience-scoped authorization_details: an action the AS contained denies out_of_authority at the PDP though the credential still carries it, and the credential's own authority stays a separate bound` | the authority view is the Status response's effective set, the credential's authority a separate bound |
| Credential validity and presenter proof stay separately enforced | `the separated AS-native configuration: the credential and its presenter stay separately enforced (#1101) > refuses a token presented under another holder's DPoP key though its Mission is active, before any decision`; `the separated AS-native configuration: the PDP decides on its own signed Status read (#1101) > decides over the Status response's audience-scoped authorization_details: an action the AS contained denies out_of_authority at the PDP though the credential still carries it, and the credential's own authority stays a separate bound` | |
| Bob for Alice, with and without `openid` | `Approver and Subject stay separate identities (@spec mission#approval-authentication, #826) > refuses openid invalid_scope when the Approver is not the Subject, leaving no Mission, grant, code or session for the Subject` and `Approver and Subject stay separate identities (@spec mission#approval-authentication, #826) > approves for another principal without openid: the token and introspection carry the Subject, the record the Approver, and the provider account and session the Approver`; on the assembled path, without `openid`: [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > names the Subject in the token and the Approver in the Mission record: Bob approves for Alice without openid (#253)`; with `openid`, PAR refuses `invalid_scope` because OIDC is off on this target: [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses every optional AS capability outside the D332 set with its standard error, token revocation aside, which the record policy serves: one probe for each of the 13, and no Mission touched` | |
| High-risk approval below the published floor | `the published approval-authentication floor at the approval decision (@spec mission#approval-authentication, #826, D425) > refuses high-risk authority approved headlessly, even when the approval service's registration claims mfa` and `the published approval-authentication floor at the approval decision (@spec mission#approval-authentication, #826, D425) > refuses high-risk authority, with no client request, from a browser Approver whose achieved acr the floor does not accept: no Mission, Grant, code or Subject session`; on the assembled path, through the upstream Approver login (#1320): [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses a high-risk approval after a password-only login at the upstream provider (acr pwd): access_denied, with no Mission and no code (#1320)`, [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses a high-risk approval when the upstream login is older than the floor's 300 seconds at the decision: access_denied, with no Mission and no code (#1320)` and [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses a login whose ID Token does not verify against the upstream provider's keys, a password-only login rewritten to claim mfa: no login is recorded, and no Mission or code exists (#1320)`, and the admitted case [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > admits a high-risk approval after a fresh login at the upstream provider with Bob's password and the one-time code his device received: the provider asserts mfa, and the AS records that token's acr and auth_time (#1320)` | |
| Revoke during issuance | below the stack, at the AS, on each path this target issues on: `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > code exchange: a revocation committed after the gate and the signature is refused invalid_grant with mission_error revoked and no token member, where the same exchange without it delivers`, `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > refresh: a revocation committed after the gate and the signature is refused invalid_grant with mission_error revoked and no token member, where the same refresh without it delivers`, `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > a revocation committed while the request-path drain runs, the last awaited step before release, is still refused invalid_grant with mission_error revoked and no token member`, `the release fence at the transaction endpoint (@spec mission#issuance-gating, txn-authorization#challenge-redemption, #250) > a Mission revoked during the transaction token's mint is refused access_denied with no token member, and a later poll is refused too, never served the stored token; the same poll without it delivers` and `the release fence at the transaction endpoint (@spec mission#issuance-gating, txn-authorization#challenge-redemption, #250) > a Mission revoked while the request-path drain runs, after the mint and the issuance record, is refused access_denied with no token member`; a suspension at the same point delivers: `the release fence refuses only an ended Mission (@spec mission#issuance-gating, #250) > a suspension committed at the same point, after the gate and the signature, still delivers the code exchange's tokens` and `the release fence at the transaction endpoint (@spec mission#issuance-gating, txn-authorization#challenge-redemption, #250) > a suspension committed during the mint still delivers the transaction token` | not on the assembled path: a commit placed inside one issuing request needs a hook the launcher does not expose. The guarantee is for one process. Still #250's: a crash after the count, a lost response, the replay of a lost response, the window between the approval commit and the code (#916), the refund of a fenced derivation's count (#935), and multi-process issuance (#641) |
| Restart and uncertain recovery | the unit-level witnesses in §7; on the assembled path: [FGA] `the as-native target restarted on the same store files against a live OpenFGA (@spec runtime#idempotency, #253) > reopens the PEP's write reservations: a key scheduled before the restart is still recorded completed after it, and the restarted target schedules afresh (co-resident)` | the PDP claim bound across a restart stays at the unit level: a prior process's unsettled claims close indeterminate with an operator alert, a stated bound (§7) |
| Emission failure | the six #1104 tests in §6; on the assembled path: [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > reports a completed record that cannot be written as an emission_failed gap, not a refusal: the effect stands once, nothing records it completed, and the same transaction token executes nothing again (#253)` | settlement from the connector ledger waits on the permit and lease, so it stays witnessed below the stack (§6) |
| Unknown or authoritative argument member | `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > an argument member the served schema does not declare is refused invalid_request with no PDP call and one Refusal Record` and `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > an authoritative member (D34) is refused invalid_request with no PDP call and one Refusal Record` (§3); on the assembled path: [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses an undeclared argument member and an authoritative member over the endpoint as invalid_request, with no PDP call, one Refusal Record each and no effect (#253)` | |

**Revoke during issuance.** The AS answers a derivation when its release
fence decides to release the result
(`services/authorization-server/src/adapters/provider.ts:2369-2372`). The
fence is the first `provider.use`, so it runs after every other response
wrapper and the request-path drain (`:2609`), and nothing in the AS awaits
after it. A revocation committed before it gets the path's own refusal and no
token: `invalid_grant` with `mission_error` on the code exchange and the
refresh, and `access_denied` at the transaction endpoint, after the mint
(`services/authorization-server/src/adapters/transaction-authorization.ts:799-814`).
A revocation committed after it is acknowledged after the token was
answered, and the PEP refuses the token at its next decision (§4). Only an
ended Mission is refused; a suspension in the window still delivers, and the
PEP refuses its use.

Each new test in the pack must fail when its guard is disabled, and a ledger
row reaches `tested` only with an exact `describe > it` citation at the
correct surface and role.

## 11. Claim review

#253 Sketch step 5, reviewed at origin/main `73a2e86b`: one row per claim
this contract makes for the target (§1, §2, §8) and per overlay obligation of
[provider-integration-port.md](provider-integration-port.md) §5. Each cited
test exists at that revision, except the approval-wording row's, which #1328
added, the high-risk approval row, re-reviewed for #1320 at `aebaa812`,
whose witnesses exist from that commit, and the revoke-during-issuance rows,
re-reviewed for #250's release fence, whose witnesses that change added; the
sections named hold the full witness lists.
Status:

- `witnessed`: on the assembled target, `composeStack({ target: "as-native" })`
  or its launcher (`demo/test/as-native-stack.test.ts`).
- `witnessed below the stack`: at the AS, PEP, PDP or server surface only.
- `stated bound`: a limit the target states in place of a guarantee.
- `excluded`: not claimed; refused where a refusal exists.
- `open`: claimed or required, with no witness.

| Claim | Witness | Status | Owner |
|---|---|---|---|
| One issuer and trust domain: the launcher composes exactly the target, with the D332 AS capability set and no MAS join route (§2) | `the as-native launcher in process, OpenFGA client stubbed (D332) > composes exactly the target from its own configuration: the D332 capability set, no dev ordinary issuance, no MAS join route and no test fixture; it requires the record operator's secret, at least 32 characters, and never prints it` | witnessed | JWKS fetched once at assembly: #831 |
| Every optional AS capability outside D332 refuses with its standard error (§2) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses every optional AS capability outside the D332 set with its standard error, token revocation aside, which the record policy serves: one probe for each of the 13, and no Mission touched` | witnessed | none |
| HTTP MCP with a verified DPoP proof only (D315) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses the AS-issued token with no DPoP proof at the HTTP gate, before the PEP: no evidence and no decision` | witnessed | none |
| The in-process mediated channel (§8) | none: it verifies no proof of possession (port §5.1) | excluded (D315) | none; `runtime.custody.high-consequence-credential-sender-constrained` stays `todo` |
| The MAS join route (§2) | `the as-native target excludes the MAS join route at startup (D315) > fails startup, before connecting to anything, when the payments resource is configured governed` | excluded | the second route: #818 |
| Named Runtime extensions: `transaction_assurance`, `reversible_write_idempotency` and `outcome_reconciliation` are declared, not claimed (§1) | `config/enforcement-scope.json` claims only `evaluation_context_binding` (#1663) | excluded | none |
| Per-action `max_amount`, exact decimal (§3) | `PDP per-action max_amount cap compares by exact decimal value (@spec mission#max-amount) > an amount exactly at the cap permits (the comparison is <=, not <)` and [FGA] `M4 core enforcement tier > over-cap invoice denied parameter_violation` | witnessed below the stack | none: no §10 vector |
| Per-action `vendors` (§8) | [FGA] `M4 core enforcement tier > vendor outside constraint denied parameter_violation` | witnessed below the stack | none: no §10 vector |
| No aggregate cap: an Intent member the issuer does not implement, such as `max_budget`, is refused (§8) | `intent validation (@spec mission#submission-via-par) > rejects unknown top-level members (closed top level)`, with another member | excluded (D284) | #816, parked |
| Approval promises only the per-action limits (D284 ruling 2) | `approval page per-action limit wording (D284, #1328) > states that the limits apply to each action and impose no total spending cap when a derived entry carries max_amount` and `approval page per-action limit wording (D284, #1328) > does not state the per-action limit wording when no derived entry carries max_amount`, on the default assembly; see below | witnessed below the stack | none: no §10 vector |
| The local committed read per decision (D293): a revoked Mission refuses the next decision (§4) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses the next read mission_inactive once the record operator revokes the Mission at the Mission Record endpoint, with the PDP's deny Decision Evidence and no effect (#253)` | witnessed | a separated source: #1101 |
| A fresh decision at each commit phase (§4) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses the fresh commit decision mission_inactive when the Mission is revoked after a permitted preflight and prepare, and no wire exists (#253)` | witnessed | none |
| Per-class staleness, skew, permit and execution-lease bounds (§4) | `a permit expires no later than the state view it was decided against (@spec runtime#state-freshness) > caps valid_until at the state observation plus the class staleness bound` and [FGA] `M5 transaction-assurance tier > an expired execution lease is refused as permit_expired, not as a parameter mismatch` | witnessed below the stack | none: the target has no controllable clock (§10) |
| Unavailable state, PDP or decision channel fails closed (§4) | `configured PDP unavailability (@spec runtime#ride-through, authzen#failure-condition-coverage) > refuses a decision function that throws synchronously as pdp_unreachable, with one Refusal Record and no effect` | witnessed below the stack | none |
| A Mission the loader does not find refuses `unknown_mission` (`services/mcp-payments/src/pep.ts:1357`), as every pre-restart Mission does after a restart (§7) | `a Mission-bound credential whose Mission the loader does not hold is refused unknown_mission at the resource's HTTP endpoint, before any decision (@spec runtime-evidence#pre-decision-refusal, #1329, D496) > a schedule_payment under an unknown Mission is refused with one verifiable signed refusal (state_unavailable), no PDP request, no Decision Evidence and no business effect; the same write under the held Mission schedules` and, across a restart of the target on a key ring with the kernel in memory, `the as-native launcher in process, OpenFGA client stubbed (D332) > refuses, after a restart on the same key ring with the kernel and the pending operations in memory, a pre-restart Mission-bound token unknown_mission and a pre-restart transaction token txn_unknown, before any decision and with no effect (#1337)` | witnessed | none |
| Run to completion inside the permit after a revocation; no instantaneous revocation (§4) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > runs an admitted wire to completion once when the Mission is revoked after its permit, with completed Execution Evidence, and refuses the next decision mission_inactive (#253)` | stated bound | none |
| Current effective Mission authority (§5) | [FGA] `PDP decisions against OpenFGA (@spec authzen) > out-of-authority action -> deny out_of_authority` | witnessed below the stack | none |
| Token authority at the PEP and the PDP (D411) | `the PDP enforces the credential bound independently (@spec runtime#input-authority, D312) > refuses an action the allowing Mission and policy permit but the narrower credential omits`; on the target, its one narrower credential: [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses an unconsumed transaction token for any other tool, a read or a wire, as txn_action_mismatch, before a decision and with no effect (#253)` | witnessed below the stack; gate met (D411) | none |
| Independently administered Resource policy (D436) | [FGA] `the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828) > an AS-issued DPoP-bound read permits; the administrator's revocation of only Alice's acme entitlement refuses the next read resource_policy with no effect; restoring it permits; and after a restart attached to the same store a revocation made before it still refuses until restored (co-resident)` | witnessed | none |
| Each gate is independently necessary (§5) | `runtime decision gates are independently necessary (@spec runtime#decision) > a stale freshness failure denies even though authority, the Mission's contextual check and Resource policy all permit` | witnessed below the stack | none |
| Action-bound approval for `send_remittance_email`, redeemed at the AS transaction endpoint (§3) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > denies send_remittance_email with a transaction challenge, redeems the approval at the AS transaction endpoint, and executes the retry under the transaction token exactly once` | witnessed | none |
| Delegated approval (acceptance item 2): Bob approves for Alice, and the Approver and the Subject stay distinct (§10) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > names the Subject in the token and the Approver in the Mission record: Bob approves for Alice without openid (#253)` | witnessed | none. With `openid` the target refuses `invalid_scope`, because OIDC is off (§2, §10); the case needs neither OIDC nor agent-to-agent delegation enabled |
| High-risk approval rests on the published authentication floor (D425), over an Approver authentication the AS verifies (#1320, D496) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > admits a high-risk approval after a fresh login at the upstream provider with Bob's password and the one-time code his device received: the provider asserts mfa, and the AS records that token's acr and auth_time (#1320)`, [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses a high-risk approval after a password-only login at the upstream provider (acr pwd): access_denied, with no Mission and no code (#1320)`, [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses a high-risk approval when the upstream login is older than the floor's 300 seconds at the decision: access_denied, with no Mission and no code (#1320)` and [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses a login whose ID Token does not verify against the upstream provider's keys, a password-only login rewritten to claim mfa: no login is recorded, and no Mission or code exists (#1320)`; the same in `the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315)`; the ID Token checks and the mapping below the stack (`the approval surface's upstream Approver login (@spec mission#approval-authentication, #1320, D496)`, every case) and the provider's own authentication (`the reference upstream OpenID Provider authenticates the Approver (@spec mission#approval-authentication, #1320, D496)`, every case) | witnessed | none: a deployment substitutes its own provider and identity mapping (§12) |
| The operation allowlist: an unknown tool refuses before any PDP call (§3) | `intake refuses a request outside the tool's served schema before any PDP call (@spec operation-profile-payments-v1, D316) > the signed Refusal Record names request_invalid for arguments outside the schema, request_unsupported for an unknown tool and capability_source_unresolvable for an unreadable schema, each with no PDP call and no effect` | witnessed below the stack | none |
| Intake: arguments outside the closed schema refuse `invalid_request` before any PDP call (§3) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses an undeclared argument member and an authoritative member over the endpoint as invalid_request, with no PDP call, one Refusal Record each and no effect (#253)` | witnessed | none |
| Parameter digest and phase binding at use (§3) | [FGA] `M5 transaction-assurance tier > TOCTOU in the decision->commit window refuses before the connector commits` and `compound-action phases (@spec runtime#compound-actions) > refuses a commit presenting prepare's permit, zero connector effects` | witnessed below the stack | none |
| Keyed writes: PEP-reserved idempotency with a durable record (§7) | [FGA] `the as-native target restarted on the same store files against a live OpenFGA (@spec runtime#idempotency, #253) > reopens the PEP's write reservations: a key scheduled before the restart is still recorded completed after it, and the restarted target schedules afresh (co-resident)` | witnessed | none |
| `hold_transfer`: one single-use permit, redeemed once (§3) | `single-use permits on the unkeyed write path (@spec runtime#single-use-identifiers, #1080) > a second presentation of one hold_transfer Decision is refused permit_consumed, releases no second hold, and records the suppression against the same evaluation_id` | witnessed below the stack | none |
| Transaction tier: a single-use permit under the PDP-held Exact claim (§8) | [FGA] `M5 transaction-assurance tier > the SAME evaluation identifier presented again is refused as permit_consumed, and the completed record stands` | witnessed below the stack | none |
| A repeat of an unchanged operation under a new key is refused, never executed twice (§7) | [FGA] `M5 transaction-assurance tier > a FRESH permit for an already-claimed operation is refused as operation_already_claimed and does not double-execute` | stated bound | none |
| Decision Evidence verified before a permit is used (§6) | `a permit the PDP did not evidence is refused, never executed (#741) > refuses the action when the decision carries no Decision Evidence` | witnessed below the stack | none |
| Completed Execution Evidence on the transaction tier (§6) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > runs an admitted wire to completion once when the Mission is revoked after its permit, with completed Execution Evidence, and refuses the next decision mission_inactive (#253)` | witnessed | none |
| Missing evidence after an effect is a reported gap, never a refusal (§6) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > reports a completed record that cannot be written as an emission_failed gap, not a refusal: the effect stands once, nothing records it completed, and the same transaction token executes nothing again (#253)` | witnessed | none; settlement from the ledger is witnessed below the stack (§6) |
| An outcome nothing establishes closes `indeterminate` with the declared alert (§2) | `the declared outcome reconciler runs the reconciliation (@spec runtime#evidence outcome reconciliation, #1103) > an outcome nothing establishes stays open, closes indeterminate when its window closes, and raises the declared alert exactly once, never from a run's open list` | witnessed below the stack | none |
| The declared reconciler runs at launch and on its interval, sweeping both PEP tables (§7) | `the as-native launcher in process, OpenFGA client stubbed (D332) > starts the declared outcome reconciler at launch, a third of the PT15M window apart, and its first run raises no alert; close stops it before the claim domain closes, in co-resident and remote PDP mode`; the sweeps: `the declared outcome reconciler's loop (@spec runtime#runtime-conformance, #1103) > each run sweeps the completed reservations and consumed permits past their retention` | witnessed | none |
| Restart: only the PDP claims, the PEP reservations and a configured key ring survive; no Mission does, and a prior process's claim closes `indeterminate` with the alert, never reconciled (§7) | `the composed stack's declared outcome reconciler (@spec runtime#evidence outcome reconciliation, #1103) > a prior process's unsettled claim raises one operator_alert JSON line on stderr when the restarted stack's reconciler runs past its window` | stated bound | #250 |
| The AS signs from a key ring kept across restarts, or from per-boot keys; the launcher refuses neither or both (§7, §12) | `the as-native launcher in process, OpenFGA client stubbed (D332) > signs with a configured key ring and says so; a ring for another issuer refuses before anything connects (#831)` and, across a restart of the whole target on the same ring, `the as-native launcher in process, OpenFGA client stubbed (D332) > honors a Mission token issued before a restart of the whole target, with a key ring and a kernel file: the same token, DPoP-bound, reads after it (#1815 gap 1)` and `the as-native launcher in process, OpenFGA client stubbed (D332) > refuses, after a restart on the same key ring with the kernel and the pending operations in memory, a pre-restart Mission-bound token unknown_mission and a pre-restart transaction token txn_unknown, before any decision and with no effect (#1337)` | witnessed | none: rotation, retirement, compromise and the consumers' refreshing key sets are merged (§12) |
| Exactly the contract's components: what the launcher enables and exposes is the AS, the HTTP MCP endpoint, the challenge-JWKS listener and, in remote mode, the PDP hop; it also constructs the cross-domain RAS and SaaS objects in process, unexposed (port §6 item 10) | none | stated bound | #253, pending #1331 |
| Execution Evidence for a successful call outside the transaction tier (§6, §8) | `every consequential permit's final disposition is one Execution Evidence record at the resource's HTTP endpoint (@spec authzen#execution-evidence-requirement, authzen#conformance, #1640) > a completed keyed reversible write (schedule_payment) over HTTP with DPoP schedules once with exactly one signed completed Execution Evidence record linked to the permit's evaluation`, with the read and `hold_transfer` siblings | witnessed below the stack | none |
| Revoke during issuance: a revocation committed before the AS releases a token refuses that token, within one process (§10) | the §10 witnesses, at the AS: `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > code exchange: a revocation committed after the gate and the signature is refused invalid_grant with mission_error revoked and no token member, where the same exchange without it delivers` and `the release fence at the transaction endpoint (@spec mission#issuance-gating, txn-authorization#challenge-redemption, #250) > a Mission revoked during the transaction token's mint is refused access_denied with no token member, and a later poll is refused too, never served the stored token; the same poll without it delivers`; inherited below | witnessed below the stack | the cases the fence does not reach (§10): #250, #916, #935, #641 |
| A failed commit predicate that retains the permit; transaction-grade resource witnesses (§8) | none: no connector claims a commit-point predicate | excluded | #817 |
| Compromise containment; an unattended prohibited-class exception (D284 ruling 5) | none | excluded | #820, parked; #813 |
| Context-drift vectors, conditional (§8) | none | excluded | #773 |
| The launcher wrappers: the dev-CA check, argument and signal forwarding and exit status of `scripts/as-native.mjs`, and `pnpm resource-policy`'s wrapper (§12) | none | excluded: no wrapper-coverage claim; a disclosed operational residual | #1330 |

Counts: 15 `witnessed`, 16 `witnessed below the stack`, 4 `stated bound`,
9 `excluded`, 0 `open`.

**Approval wording (D284 ruling 2).** The approval page shows the derived
Authority Set as JSON under "Derived authority (what approval grants)"
(`renderApprovalPage`,
`services/authorization-server/src/adapters/provider.ts`). Its only amount
and vendor limits are each entry's `max_amount` and `vendors`, which the PDP
enforces per action (§3), and the Intent's closed top level admits no
aggregate member (`TOP_LEVEL`,
`services/authorization-server/src/kernel/intent.ts:49-57`). The page grants
no aggregate cap. Where an entry it grants carries `max_amount`, the page
states beneath the derived authority: "These limits apply to each action.
This approval does not impose a total spending cap across the Mission."
(D496, #1328). A Mission with no `max_amount` entry, such as a read Mission
whose entries carry only `vendors`, shows no such text. Both cases are
tested on the rendered page of the default assembly (the row above); this
target's AS serves the same page, and no assembled test renders it.

**Inherited from #873.** #253 inherits the floor's limits (D408, D417).
Each obligation is resolved under the floor's own contract,
[issuance-only-deployment.md](issuance-only-deployment.md); selecting this
target is not evidence for any of them.

| #873 obligation | Floor resolution | On this target | Witness or owner |
|---|---|---|---|
| Revoke during issuance; failure after counting, signing or index acceptance; lost delivery (acceptance 2) | Floor §4, Issuance failure and revocation boundaries: each case has its outcome; a revocation before release is refused by the release fence, witnessed for one process; the others are unsupported under #250, except a failure after counting that the request observes, which returns the count (#935, D772); no kernel reservation witness is cited for the code flow | The same code flow, with the same release fence (§10). A token answered before a revocation commits is refused at its first use after it, because the PEP reads committed state per decision (§4). The transaction endpoint, which the floor does not run, re-runs its completion checks after the fresh decision and immediately before the mint (`services/authorization-server/src/adapters/transaction-authorization.ts:782-786`); a revocation committing during the mint (`:799-814`) or later in the request is refused by the release fence | `the release fence: a revocation committed after the save-time gate refuses at release (@spec mission#issuance-gating, #250) > code exchange: a revocation committed after the gate and the signature is refused invalid_grant with mission_error revoked and no token member, where the same exchange without it delivers`, `the release fence at the transaction endpoint (@spec mission#issuance-gating, txn-authorization#challenge-redemption, #250) > a Mission revoked during the transaction token's mint is refused access_denied with no token member, and a later poll is refused too, never served the stored token; the same poll without it delivers`, `a derivation that fails after admission (@spec mission#issuance-gating, #914 ruling 1) > the provider access-token hook: a code exchange that fails after the count, before the token leaves, returns the count (#935, D772)` and `subject credential liveness and the post-decision fence (@spec txn-authorization#challenge-redemption) > refuses when the credential is revoked DURING the fresh decision, and mints nothing`; the rest: #250 |
| Every persistence claim states its restart outcome; nothing durable is inferred from a file-backed kernel (acceptance 3) | Floor §4, Restart and recovery: the shipped launcher loses every store; a file-backed kernel restores the kernel only; a restart is not revocation, and with ephemeral keys the key-resolvability rule is unmet across one, while a key ring keeps the key | The kernel, with its continuation tables (#1307), and the provider run in memory, so no Mission, grant or refresh token survives; the AS keys are a key ring or per boot (#1299); only the PDP claims, the PEP reservations and a configured ring are durable (§7) | [FGA] `the as-native target restarted on the same store files against a live OpenFGA (@spec runtime#idempotency, #253) > reopens the PEP's write reservations: a key scheduled before the restart is still recorded completed after it, and the restarted target schedules afresh (co-resident)`; #250, #831 |
| Every advertised claim cites a test or is a residual; the closure is pinned (acceptance 4) | Floor §1 to §6, §9 | This section and §9 | this section |
| Scope projection: an `authorization_details` audience gets the entries and the `mission` claim, no `scope` | Floor §3 | Applies: payments is an `authorization_details`, Mission-aware audience. No `scope`-only Resource Server is part of this target, so the mapping-version and refresh-preservation rows hold at the AS unchanged | `scope projection at the token endpoint (@spec mission#scope-projection) > omits scope on a Mission-bound token to an authorization_details audience` |
| Delegated routing: an `act`-bearing token only to a Mission-aware audience | Floor §3 | Every exchange is off (§2), so the only `act`-bearing credential is a delegated transaction token; payments is Mission-aware | `delegated routing of transaction tokens (@spec mission#rs-enforcement) > refuses invalid_target, opening no approval, an act-bearing transaction token for a Challenge-Issuing Resource not classified Mission-aware, and admits it once the resource is` |
| Capability exclusions | Floor §8 | D332 adds `transaction-authorization`; the record policy's `DELETE` revokes, and no deployment serves a Lifecycle `revoke`; every other capability refuses, `token-revocation` aside, which the record policy serves (§2) | [FGA] `the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315) > refuses every optional AS capability outside the D332 set with its standard error, token revocation aside, which the record policy serves: one probe for each of the 13, and no Mission touched` |
| JWT-only and fresh-introspection admission bounds; no cancellation of admitted work | Floor §1, §2 | Neither path is this target's state source: the PEP reads committed state per decision (D293) and consumes no introspection (D411). No cancellation carries over as run to completion (§4) | the committed-read and run-to-completion rows above |
| Final checks and a D-row; no normative text, #424 schema or runtime claim (acceptance 5) | #873 closed (D417) | This review adds no normative text, schema or ledger row | the merging PR's checks |

## 12. Run it

`pnpm as-native` (`scripts/as-native.mjs`, `demo/src/as-native-serve.ts`)
assembles this target with `launchAsNative` (`demo/src/as-native.ts:84`): the
AS on 4400 with the issuance profile plus exactly the D332 capability set
under the record policy (§2), whose record operator, `as-native-record-operator`,
ends `ap-agent`'s Missions with the `DELETE` at the Mission Record endpoint
by HTTP Basic, the `mcp-payments` PEP over HTTP MCP
at `http://localhost:4403/mcp`, the PDP, OpenFGA and the in-process approval
service, with no MAS join route. That service approves on the AS's browser
approval surface, because the published approval-authentication floor
(D425, `config/approval-floor.json`) refuses a headless approval of payment
execution or remittance.

At each approval the Approver logs in through an upstream OpenID Provider
that the launcher starts on a port of its own (`demo/src/approver-idp.ts`,
#1320, D496). The approval surface sends the Approver's user agent there
with an authorization code request (PKCE `S256`, `state`, `nonce`,
`prompt=login`, `acr_values=mfa`), bound to that user agent by a cookie of
its own for each login, so several logins can be in flight in one browser.
The provider checks Bob's password and then a one-time code it sends to his
enrolled device, and asserts `acr` `mfa` only when both succeed (`pwd`
for the password alone), with the `auth_time` of that login. The AS
exchanges the code, validates the ID Token (OpenID Connect Core 1.0 Section
3.1.3.7: the signature against the provider's JWKS, `iss`, `aud`, `azp`,
`exp`, `iat` and `nonce`), maps the issuer-qualified identity
(`iss` and `sub`) to its Approver `bob`, and records the token's `acr`
and `auth_time`, which the floor evaluates unchanged at the decision
(`services/authorization-server/src/adapters/approver-login.ts`). A login
that fails any check records nothing, so no decision can rest on it. Bob's
password and device exist only in the in-process console, generated at each
boot. The device is an in-process stand-in: it shows the reference
authentication exchange, and it is not evidence of an independently
deployed possession factor. A deployment substitutes its own provider and
identity mapping, and the AS side is unchanged:
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > admits a high-risk approval after a fresh login at the upstream provider with Bob's password and the one-time code his device received: the provider asserts mfa, and the AS records that token's acr and auth_time (#1320)`,
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > refuses a high-risk approval after a password-only login at the upstream provider (acr pwd): access_denied, with no Mission and no code (#1320)`,
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > refuses a high-risk approval when the upstream login is older than the floor's 300 seconds at the decision: access_denied, with no Mission and no code (#1320)`,
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > refuses a login whose ID Token does not verify against the upstream provider's keys, a password-only login rewritten to claim mfa: no login is recorded, and no Mission or code exists (#1320)`
and
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > admits a low-risk approval after a password-only login at the upstream provider: the floor does not apply (#1320)`.
The provider's authentication is witnessed on its own
(`the reference upstream OpenID Provider authenticates the Approver (@spec mission#approval-authentication, #1320, D496)`, every case), and so is each ID Token check and the mapping
(`the approval surface's upstream Approver login (@spec mission#approval-authentication, #1320, D496)`, every case). The shared demo composition (`pnpm demo:serve`,
`pnpm exhibit`) keeps its simulated recorded login (`recordApproverLogin`);
nothing here rests on it.

It mints no ordinary token. It prints the issuer, the AS capability set, the
signing-key source, the resource audience, the PDP mode, the record
operator's identifier (never its secret), the approver login provider and the
request intake. It needs `pnpm setup`, `docker compose up -d` (OpenFGA) and
`MISSION_RECORD_OPERATOR_SECRET`. Shutdown and a failed startup, a bind or the
AS's construction, close the provider's listener too:
`the as-native launcher in process, OpenFGA client stubbed (D332) > closes every listener it published and releases both store files on shutdown, in co-resident and remote PDP mode`
and
`the as-native launcher in process, OpenFGA client stubbed (D332) > refuses startup when the AS port or the declared audience's port is taken, and keeps no port, store file or kernel file open`
and
`the as-native launcher in process, OpenFGA client stubbed (D332) > refuses startup when the AS cannot be built, its kernel file a directory, and keeps no listener it opened, the upstream Approver login provider's included (#1320)`.

Its configuration is the OpenFGA connection, the Resource-policy store, the
PDP mode, the signing-key and evidence-key sources, the kernel's file, the RAS's redemption store, the opt-in request intake and the record operator's secret from the environment,
and nothing else (`asNativeLaunchOptions`, `demo/src/as-native.ts`).
`MISSION_RECORD_OPERATOR_SECRET` is required, at least 32 characters; the
launcher never generates or prints it, and refuses to start without it.
This breaks every launch configuration that predates W2 slice 6: each must
set the secret, and the refusal stays (D1458).

The deployment chooses where the AS's signing keys come from (#831).
`MISSION_KEY_RING=<absolute path>` signs with a key ring created once by
`pnpm keys init --ring <path>`: the four AS role keys (`as-token`,
`as-status`, `as-txn`, `as-continuation`) under their configured `kid`,
kept across restarts, so a token or Status response signed before a restart
still verifies after it. A ring requires its key binding record, `MISSION_KEY_BINDINGS=<absolute path>`, kept outside the ring's directory and created with the ring by `pnpm keys init --ring <path> --bindings <path>` (or once for an existing ring by `pnpm keys bind`). The AS refuses to start when the ring holds a recorded `kid` under other key material, as a lost ring recreated by `pnpm keys init` would. Recovery restores the original ring, or replaces it under new configured `kid`s: each role's `keys.<role>.kid`, with each consumer's trusted `kid`s updated explicitly. A replacement gives up continuity: tokens, Status responses and consents signed under the old `kid`s do not verify against the new ring's keys, and the operator documents that loss. The record is kept and notes the replacement; it is never deleted and recreated to admit replacement material, which is the substitution it exists to refuse (#1815, D945, D962). A start that records a new `kid` holds the record's lock, `<record>.lock`, while it re-reads and appends, so two starts never record one `kid` twice or lose each other's; a start that finds another process holding the lock is refused (#1833). The launcher checks the record before anything connects:
`the as-native launcher in process, OpenFGA client stubbed (D332) > requires MISSION_KEY_BINDINGS with a key ring, and refuses a ring recreated under the recorded kids before anything connects (#1815)`. For development the ring lives at `src/var/keys/as-signing-keys.json` and its record at `src/var/key-bindings/as-key-bindings.json`, which git ignores (`src/.gitignore` ignores `/var/`). From `src/`, `pnpm keys init --ring var/keys/as-signing-keys.json --bindings var/key-bindings/as-key-bindings.json` creates both once, and `MISSION_KEY_RING="$PWD/var/keys/as-signing-keys.json" MISSION_KEY_BINDINGS="$PWD/var/key-bindings/as-key-bindings.json"` names them. The launchers set no default: the variable is always explicit. `MISSION_EPHEMERAL_KEYS=1` generates them at each
boot instead. Neither, both, a relative path, or a ring that is missing, open
to others or created for another issuer refuses startup before anything
connects:
`the as-native launcher in process, OpenFGA client stubbed (D332) > signs with a configured key ring and says so; a ring for another issuer refuses before anything connects (#831)`.
The ring holds each role's generations. `pnpm keys rotate`, `retire` and
`compromise` change them with the AS stopped, and a change takes effect at
its next start; `pnpm keys verify` records what the running AS publishes
(`channel-key-matrix.md`). A compromise withdraws the key from `/jwks` and
lists it, revoked, in the historical key set at `/historical-jwks`
(`mission_historical_jwks_uri`). Once the AS restarts with the compromise
applied, a consumer that holds the AS's keys through the refreshing resolver,
`IssuerKeys` (the payments resource, the RAS, the separated MAS pilot's PDP
and the Signals receiver's resynchronization; `channel-key-matrix.md`),
stops accepting the key for a new signature verification within the
freshness lifetime it cached, 300 s in the reference: when its cached
`/jwks` set expires, or, for a Status consumer configured while the
issuer advertised a historical key set, sooner when it refetches that set,
whose compromise it never un-learns. A Status consumer configured before
the first compromise holds no set, reads the issuer's metadata only at
configuration, and stops at the `/jwks` expiry; it also has no listed key
for an audit read until it is configured again. No
reference launcher constructs a Signals receiver; one a deployment wires
holds its Status keys as the PDP does, `missionStatusIssuer(...).keys`
(#1810). The bound is for new verifications only; it is not a cutoff for an
observation, decision or permit accepted under the key before then. A
consumer that pins a key from its configuration is outside it until its
configuration drops the key. The deployment also chooses its evidence keys
(#831, D901): `MISSION_PEP_EVIDENCE_KEYS=<absolute path>` and
`MISSION_PDP_EVIDENCE_KEYS=<absolute path>` name the PEP's and the PDP's
evidence key files, created once by `pnpm evidence-keys init`, so a record an
earlier boot signed still verifies; `MISSION_EPHEMERAL_EVIDENCE_KEYS=1`
generates them at each boot instead. Neither, both, one file without the other
or a relative path refuses startup, and both files load, each as its own
holder's, before anything connects:
`the as-native launcher in process, OpenFGA client stubbed (D332) > requires an explicit evidence-key choice, the key files or keys generated at each boot, and loads both files as their holders' before anything connects (#831, D901)`.
`MISSION_KERNEL_STORE=<absolute path>` keeps
the Mission kernel in that file across restarts, and requires
`MISSION_KEY_RING`; absent, the kernel is in memory. The launcher creates the
file's directory, prints which it runs, and releases the file on close:
`the as-native launcher in process, OpenFGA client stubbed (D332) > keeps the kernel in the file MISSION_KERNEL_STORE names, with a key ring: a Mission issued before a restart is the same record after it (#250)`.
It restores the kernel only, never the provider's grants, and it is recovery for
one process on one host. It also requires a recovery witness
(`MISSION_KERNEL_WITNESS`, created once with `pnpm kernel-recovery init`): the
kernel holds its file exclusively and starts only when the store matches the
witness, so a store restored from before it refuses startup:
`the as-native launcher in process, OpenFGA client stubbed (D332) > refuses to start on a kernel store restored from before its recovery witness, and starts again once the witnessed store is back (#250 step 3)`.
And it requires the provider's cookie-signing keys
(`MISSION_COOKIE_KEYS=<absolute path>`, a file of keys of at least 32
characters, one per line, the first signing): with keys generated at each
start, an approval decision delivered again after a restart names no
interaction the AS can read:
`the signing key ring file (@spec #831 slice 1) > a kernel kept in a file needs the provider's cookie-signing keys kept with it: MISSION_COOKIE_KEYS is an absolute path to a file of keys of at least 32 characters, one per line, so an approval interaction outlives a restart (@spec mission-base#approval, #2095)`.
`MISSION_RAS_REDEMPTIONS=<absolute path>` keeps the RAS's single-use ID-JAG
claims in that file across restarts (#1767), and `MISSION_KEY_RING` requires
it: with issuer keys that survive a restart, an ID-JAG the RAS redeemed
before it would redeem again. `pnpm ras-redemptions init --file <path>`
creates the file once. The launcher never creates one: a missing store, or
one `init` did not create, refuses startup before anything listens:
`the as-native launcher in process, OpenFGA client stubbed (D332) > requires MISSION_RAS_REDEMPTIONS with a key ring, and refuses a missing or uninitialized store before anything listens, creating none (#1767)`. Its restart is witnessed:
`the as-native launcher in process, OpenFGA client stubbed (D332) > keeps the RAS's single-use claims in the file MISSION_RAS_REDEMPTIONS names, with a key ring: an ID-JAG redeemed before a restart is refused after it (#1767)`.
A lost store is restored, not replaced, while any grant it could have
recorded is still acceptable; a restored older copy loses the claims made
after it was taken, and nothing detects that (D901).
`MISSION_REQUEST_INTAKE=1` starts the demo request intake
(`demo/src/request-intake.ts`) and enables the AS's
`mission-request-provenance` type in one step (#939 slice 2b-2, D1221). The
intake starts first, for this AS's issuer; the upstream provider also hosts
the originator Alice, an account of her own, with the intake registered as
a client of its own and `amr` issued; and the AS trusts exactly the intake's
signer under `config/request-provenance.json`'s declared bounds, which also
set the intake's assertion lifetime and maximum capture age. The file stays
`enabled: false`, and the type is accepted, not required of any client. The
launcher prints the intake's login URL. Alice signs in there, captures her
instruction on the intake's capture page and hands the workflow token the
page shows to the agent, which asks the intake to sign its Intent and pushes
it, witnessed in Chrome:
`the as-native target with MISSION_REQUEST_INTAKE=1, its originator in real Chrome (@spec request-provenance#capture, request-provenance#intake-isolation, #939 slice 2b-2, D1221) > Alice signs in through Chrome at the IdP with her password and her device's code, captures her instruction on the intake's page and reads the workflow token there; the agent's push as ap-agent with the intake's assertion is approved by Bob, and the Mission's facts carry her login's acr, amr and auth_time and the intake's signer`.
Any other value refuses startup by name. The type's replay history and
acceptance records are kept on the kernel's database (D1119 Q5, #1963), so
beside `MISSION_KERNEL_STORE` they are in the kernel's file and survive a
restart with it, and close releases the intake, the provider and the file:
`the as-native launcher in process, OpenFGA client stubbed (D332) > starts with MISSION_REQUEST_INTAKE=1 beside MISSION_KERNEL_STORE, the type's replay store in the kernel's file, and on close releases every listener it opened, the request intake's and the upstream provider's included, and the kernel's file (D1119 Q5, #1963, D1221)`.
The restart itself is witnessed on the AS, since the intake's signing key
is generated at each boot and a pre-restart assertion would be refused for
its key before replay is reached: a committed assertion is refused as
replay after a restart, and a deferred activation staged before it relies
on the push's acceptance record after it:
`replay across a restart (@spec request-provenance#replay, D1119 Q5, #1963) > refuses as replay after a restart an assertion whose push committed before it, keeps the committed pair past exp plus the clock-skew allowance within its retention, and sweeps it once the retention ends`
and
`the acceptance record across a restart (@spec request-provenance#replay, deferred-approval#deferred-sequencing, D1119 Q1, Q2 and Q5, #1963) > activates after the restart and past the assertion's exp a deferred approval staged before it, relying on the push's acceptance record from the kernel's file: the push's verification time and facts, and no verification again`.
A pushed request, its interaction and the Approver's session are the
provider's, in its memory, so a push accepted before a restart cannot be
authorized, rendered or decided after it:
`replay across a restart (@spec request-provenance#replay, D1119 Q5, #1963) > does not keep the pushed request across a restart: it is the provider's, in its memory, so the authorization endpoint refuses its request_uri invalid_request_uri, while the committed pair still refuses the assertion as replay`.
A failed construction releases the intake and the provider:
`the as-native launcher in process, OpenFGA client stubbed (D332) > refuses startup with MISSION_REQUEST_INTAKE=1 when the AS cannot be built, its kernel file a directory, and keeps no listener it opened, the request intake's and the upstream provider's included (#939 slice 2b-2, D1221)`.
On loopback the intake and the provider share the host `127.0.0.1`, so each
receives the other's cookies (RFC 6265 Section 8.5), and a page on any port
of that host is the intake's own site; a deployment gives each party its own
host:
`the as-native target with MISSION_REQUEST_INTAKE=1, its originator in real Chrome (@spec request-provenance#capture, request-provenance#intake-isolation, #939 slice 2b-2, D1221) > the loopback limitation (RFC 6265 Section 8.5): cookies are scoped by host, not port, so Chrome sends the intake's session cookie to the IdP on the same host and another port, the IdP's session cookie to the intake, and the session cookie with a form POST from a page on another port of the intake's host`.
With `OPENFGA_STORE_ID` and `OPENFGA_MODEL_ID`
set it attaches to that store and model, verifying the model and creating
nothing; with neither it bootstraps a development store seeded from
`config/seed/resource-policy.json` and prints its ids (#828):
`the as-native launcher in process, OpenFGA client stubbed (D332) > attaches to a configured Resource-policy store and model: it reads the model back and creates, writes and seeds nothing (#828)`.
A value that is set but unusable, one of the two store variables without
the other, an unreachable OpenFGA or a port already in
use fails startup with one `as-native: startup failed:` line and exit status
1, and a failed startup releases what it opened. SIGINT, SIGTERM or SIGHUP
closes every listener and both store files and exits 0. The launcher refuses
any composition but the target, the minting fixture included:
`the as-native launcher in process, OpenFGA client stubbed (D332) > composes exactly the target from its own configuration: the D332 capability set, no dev ordinary issuance, no MAS join route and no test fixture; it requires the record operator's secret, at least 32 characters, and never prints it`,
`the as-native launcher in process, OpenFGA client stubbed (D332) > refuses an unusable configuration by name, before anything connects`,
`the as-native launcher in process, OpenFGA client stubbed (D332) > refuses startup when the AS port or the declared audience's port is taken, and keeps no port, store file or kernel file open`
and
`the as-native launcher in process, OpenFGA client stubbed (D332) > closes every listener it published and releases both store files on shutdown, in co-resident and remote PDP mode`.
The server entry also runs as its own process against a stand-in OpenFGA:
`the as-native launcher process, the entry pnpm as-native runs, against a stand-in OpenFGA (D332) > starts exactly the target and prints it, then on SIGTERM closes every listener and exits 0`,
`the as-native launcher process, the entry pnpm as-native runs, against a stand-in OpenFGA (D332) > exits 1 with one startup-failure line, before anything listens, when its configuration is unusable or OpenFGA is unreachable`
and
`the as-native launcher process, the entry pnpm as-native runs, against a stand-in OpenFGA (D332) > exits 1 with one startup-failure line, and releases the AS port, when the declared audience's port is taken`.
The wrapper's dev-CA check, argument and signal forwarding and exit status
(`scripts/as-native.mjs`) have no test yet, and no wrapper coverage is
claimed: a disclosed operational residual (#1330).

`pnpm resource-policy` (`scripts/resource-policy.mjs`,
`demo/src/resource-policy-cli.ts`) changes the Resource policy in the store
the target attaches to: `grant` or `revoke` an entitlement
(`--iss <issuer> --sub <subject> --relation reader|payer` and `--vendor` or
`--invoice`), or `move-invoice`. It needs `OPENFGA_STORE_ID` and
`OPENFGA_MODEL_ID` and never creates a store (#828). Its wrapper has no test
yet (#1330).

The target is HTTP MCP with verified DPoP only (D315). A request without a
proof, or with a proof under a key other than the token's `cnf.jkt`, is
refused before the PEP, and so is a baseline-Join credential:
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > refuses the AS-issued token with no DPoP proof at the HTTP gate, before the PEP: no evidence and no decision`,
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > refuses a DPoP proof under a key other than the token's cnf.jkt at the HTTP gate, before the PEP: no evidence and no decision`
and
`the as-native target with the test-only ordinary-token minting fixture, OpenFGA client stubbed (D315, D332) > refuses a baseline-Join credential (an AS-issued ordinary token with no mission claim) with a valid proof: no join route admits it`.
That last test mints its ordinary credential through the test-only
`testOrdinaryTokenMinting` composition (§2), never through the launcher's.
The in-process mediated channel, which the demo agent uses, is outside the
target's claims; its possession gap stays documented (§8).

Each MCP client's `initialize` opens its own session on the endpoint
(`createHttpMcpChannel`), and the client's DELETE ends it. A session belongs
to the holder whose credential opened it: the DPoP key (`cnf.jkt`), the
subject and the client. Every request on a session is authenticated first,
and another holder's credential carrying its id is answered 404
`Session not found`, as for an unknown session, before the PEP:
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > gives each successive and each concurrent client its own MCP session, each with a permitted read`
and
`the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315) > binds a session to the holder that opened it: every request on it is authenticated, and another holder's credential carrying its id is answered 404 Session not found before the PEP`.
Sessions a client never ends stay open until the process stops.

`pnpm demo:serve`, `pnpm exhibit`, `pnpm agent` and `pnpm demo` assemble the
shared demo composition (`src/DEMO.md`), which also starts the MAS join route
and other surfaces.

The separated configuration (§4) has no operator launcher: its witnesses
start the AS process (`demo/src/as-native-separated/as-process.ts`) and
compose the resource side (#1101).

## 13. Status

Adopted (D284) as the first runtime reference target; not a conformance
class, and no production-readiness or interoperability claim. This document
is #253 Sketch step 1, and its §11 is step 5. The runtime integration port
(step 2) is [provider-integration-port.md](provider-integration-port.md) §5,
which maps the overlay's obligations to their hooks in the port's eight
columns. The acceptance pack (step 3) runs on `pnpm as-native`, and §10 maps
each of its vectors to a witness or an owner. High-risk approval is met
(D513), witnessed through the upstream Approver login (#1320, §11). The two
remaining acceptance items are met, each within a stated bound:

1. **Revoke during issuance:** accepted for the demonstrated single-process
   AS paths (#1498). The release fence refuses a token whose Mission ended
   before the AS releases it, witnessed at the AS on this target's code
   exchange, refresh and transaction endpoint, below the stack (§10). The
   cases it does not reach stay open: a crash after the count, a lost
   response and its replay, the no-code window, the refund of a fenced
   derivation's count and multi-process issuance (#250, #916, #935, #641).
   `core.issuance-gating.after-acknowledged-revocation` stays `partial`.
2. **Second route (step 4):** #818's legacy-estate/MAS route, accepted under
   D609, its acceptance met box by box (#1352, #1361, #1387, #1400, #1408,
   #1435, #1456, #1466). Join Assertions and the Enterprise tier continue in
   #1454.

A separated configuration (§4, §10) demonstrates D293's separated path over
PDP-owned signed Mission Status (#1101, D1258); its outstanding portions stay
with #1101.

Disclosed residuals that make no claim: the launcher wrappers' tests (#1330)
and the unused RAS and SaaS objects the launcher constructs (#253, pending
#1331).

A later commit invalidates any statement here until it is re-checked against
that commit. #253 closes only when both reference routes are demonstrated,
unless a later owner ruling changes that requirement.
