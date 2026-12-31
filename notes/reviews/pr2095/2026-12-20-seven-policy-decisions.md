# #2095: the seven policy decisions, one at a time

Review of the seven decisions that Karl's pasted review of 2026-12-20
(D1449) asked to revisit individually. Text read at `90406128d`; the
drafts are unchanged since `b1cae5ab9`, the head that review compared.
Proposals only: nothing here is applied, and a base edit among them
needs an explicit go that lifts D1435's "No base edits" for that item.

Revised in D1450 after a second check of the first version
(`2cc28d73b`): item 7 changed from "move" to "keep", since the base's
universal issuance limit already requires what it orders; item 2
changed from "conditional endpoint" to "keep `DELETE`, make `GET`
optional", since main already required revocation by identifier; item
1 corrects the resource server's cost; items 4, 5 and 6 correct their
origin or loss.

Ruled by Karl on 2026-12-20 (D1452): items 1, 3, 4 and 7 approved as
recommended; item 2 rejected, so `GET` and `DELETE` both stay mandatory;
items 5 and 6 approved with safeguards. See "Rulings" at the end. The
recommendation for item 2 below is withdrawn.

The test, from that review: can an independent OAuth specification
adopt Mission solely to obtain bounded authority, lifetime and
termination guarantees, without also adopting implementation choices
unrelated to those guarantees?

## Summary

| # | Decision | Where | Binds | Origin | Recommendation |
|---|---|---|---|---|---|
| 1 | 300-second acceptance window | base, Acceptance Window | every AS and RS | approved plan's R6 (D1376); the number applied in D1377; D1438 restates its meaning | Keep; rule the number |
| 2 | Mandatory Mission Record endpoint | base, Mission Record Endpoint | every AS | ruling D1368 (base owns read and revoke by ID) | Keep `DELETE`; make `GET` optional |
| 3 | Refresh-token revocation ends the Mission | base, Lifecycle | every AS with `refresh` Missions | rulings D1368, D1378, D1380 (cost accepted), D1384 | Keep |
| 4 | No asynchronous delegated refresh family | base, Lineage and Extension Points | only where delegation is defined | ruling D1378 | Keep |
| 5 | Repeated approval gets the first outcome | base, Approval and Creation | every AS | direction D1394, D1396, D1406 | Soften to SHOULD |
| 6 | `purpose` cannot key a mapping | Derivation and Intent layers | only with Derivation | approved plan's test list (D1376), applied by `772f8894e`; no row decides it | Restore as a key |
| 7 | Receiving issuer orders release with revocation | base, Other Issuers | only where an issuer relationship is defined | ruling D1368; check added D1388; direction D1409, D1417 | Keep |

Rulings came by question and answer; directions, like today's review,
came as pasted messages. Both are Karl's.

Items 1, 2, 3 and 5 bind every authorization server, so the test applies
to them in full. Items 4 and 7 bind only a specification that defines
delegation or an issuer relationship. Item 6 is a layer rule, outside
the base freeze. Neither proposed base edit (2, 5) rests on a defect:
each rests on the test alone.

## 1. The 300-second window: keep, and rule the number

**Text.** The window "lasts at most 300 seconds", including propagation,
observation age and clock tolerance. Every Mission JWT's lifetime stays
within it. A specification may select a shorter window and define how
parties learn it; "Without such an agreement the client can rely only on
the upper bound above."

**Main.** Termination latency is deployment-declared; derived tokens
SHOULD be short-lived, with no number.

**Origin.** The processing plan Karl approved for execution (D1376) set
R6: "Specify the maximum delay and how relying parties learn it ... A
recommendation for short tokens is insufficient", and "A public profile
with fixed bounds suffices". D1377 then chose 300 seconds, "not as owner
rulings". D1438 states that "The 300-second window is a maximum exposure
after termination and never additional authorized lifetime"; no row
rules on the value.

**Assessment.** The number is the termination guarantee itself. The base
already applies fail-closed absence (the third option in our graduated
normativity practice) in one direction: a party that has not learned a
shorter window assumes 300 seconds. It cannot apply it in the other
direction. A maximum that a profile can raise is no maximum for a party
that does not know which profile is in force, so a longer window would
make every reliance depend on discovery first. Learning a value needs no
base metadata either way; the reason is the bound, not D1435.

**Cost of keeping.** Mission JWTs live at most 300 seconds, so clients
refresh more often. A locally validating resource server must cap its
clock tolerance at the window less the token's lifetime, which is zero
for a 300-second token; our own fixture needed that correction (D1436 to
D1439). An introspecting resource server bounds its cache by the window.
These costs fall on every locally validated Mission JWT, as the review
says.

## 2. The Mission Record endpoint: keep `DELETE`, make `GET` optional

**Text.** "An authorization server that implements this document offers
a Mission Record endpoint, which it advertises", with `GET` and
`DELETE`, three authorization modes, a client-authenticated `DELETE` for
operators "when token issuance is unavailable", and uniform 404s.

**Main.** "A Mission Issuer MUST accept, through an authenticated means
independent of possession of any token, a revocation by `mission_id`
... (so a Mission can be stopped even when no refresh token is held)",
with the wire shape out of scope. No read by identifier.

**Origin.** D1368 (ruling): "the base owns read-by-ID and revoke-by-ID";
"the record endpoint is for an operator acting by Mission ID". D1409
made `DELETE` the ending for a client whose Mission has no refresh token.

**Assessment.** Revocation by identifier is not new: main required it
and #2095 gives it a standard wire, which serves the termination
guarantee across vendors. Making the whole endpoint conditional would
leave a `refresh`-only server with no required revocation by identifier,
below main. Reading by identifier is new and serves inspection only
(Status's signed read, the PDP); "Revocation never depends on a read."

**Proposal.** Every authorization server keeps the endpoint with
`DELETE`. It offers `GET` where a specification it implements reads by
identifier, such as Status, and may offer it otherwise; any
specification that reads by identifier still reads there. W2 is
unaffected: a server that advertises Status offers `GET`. Metadata says
`mission_record_endpoint` is REQUIRED when `mission_supported` is `true`
or a profile requires it, while Mission Record Endpoint has every
implementing server advertise it; no profile in the family omits it, so
the same edit aligns the two without changing behavior.

**Kept:** every Mission can be ended by identifier at every Mission
authorization server, by any party it authorizes. **Enforcer:** the
authorization server. **Lost:** a client or tool cannot assume it can
read a Mission by identifier everywhere; it uses token introspection, or
Status where advertised. The `GET` rows (`get-members` and the read side
of the authorization rows) become conditional; no test changes.

## 3. Refresh-token revocation ends the Mission: keep

**Text.** A client "ends its own `refresh` Mission by revoking any
refresh token of its lineage", and the authorization server MUST accept
it at an advertised RFC 7009 endpoint. Revoking an access token alone
does not end it, unless the server also revokes the refresh token as
RFC 7009 Section 2.1 permits.

**Main.** Deployment policy, disclosed by a deployment that couples them.

**Origin.** D1368: "keep the MUST (RFC 7009, advertised
`revocation_endpoint`)". D1380: "Costs accepted: ... an RFC 7009
revocation of any one ends the Mission." D1384: a lineage refresh token
lives to the Mission's `expires_at`, so the client can use it to end the
Mission for the Mission's whole life.

**Assessment.** Revoking one credential does not end all work: an access
token's revocation does not. Revoking a refresh token does, because for a
`refresh` Mission the lineage is its only renewal. It is the client's
standard ending for a `refresh` Mission, through an endpoint OAuth
clients already have. Under main's model an independent client has no
dependable way to stop the work, which is the review's own "Why".

**Cost of keeping.** A client cannot revoke one refresh token of a lineage
that holds several (D1380's recovered deliveries) without ending the
Mission, and a server that cascades access-token revocation to the
refresh token ends the Mission when the client revokes an access token.

## 4. No asynchronous delegated refresh family: keep removed

**Text.** "Every refresh token the authorization server issues under the
Mission belongs to its lineage and to no other Mission." Extension Points
forbids any specification to "issue a refresh token outside the
Mission's grant lineage" or to issue from a token under the Mission one
"that expires later than that token".

**Origin.** D1378 (ruling): remove the family, and "keep disconnected
delegation as a future extension design problem outside the minimum
core".

**Assessment.** As a separate Mission, yes, and the family already has a
profile for it. Child Delegation creates a Child Mission with its own
identifier and grant lineage (a refresh token where its form is
`refresh`), which renews on that lineage, is a strict subset of its
parent, cannot outlive it, and ends when the parent ends. Under the same
Mission, no profile can define it, and D1378 left that as a future design
problem; it remains open. D1378's reason ("every refresh token under a
Mission belongs to its grant lineage, so ending the Mission reaches every
credential derived from it") is the premise of item 3. No change.

## 5. Repeated approval gets the first outcome: soften to SHOULD

**Text.** "A retried or duplicate delivery of one approval decision
within the approval interaction's lifetime MUST receive the outcome of
the first, the same response or the same refusal." Then: it "MUST NOT
create a second Mission or yield a second grant."

**Main.** Only the second rule: a repeat MUST NOT create a second
Mission; each creation path answers a repeat its own way.

**Origin.** Directions: D1394 (round 10), applied verbatim in D1396;
D1406 kept "the bounded approval-recovery MUST".

**Assessment.** The second sentence protects bounded authority. The first
protects availability: a client whose authorization response was lost
can still receive its code. Without it, the approver approves again, and
the first Mission is orphaned: active, with no credential delivered, so
nothing can be issued under it, and its client cannot end it, never
having received its refresh token. It ends at `expires_at`, or earlier by
an operator's `DELETE`, which is why item 2 keeps `DELETE` everywhere.
Meeting the first sentence costs machinery unrelated to the three
guarantees: authorization responses that carry codes stored at rest for
the interaction's lifetime, a sweep, and per-interaction serialization
of decisions (D1394, D1395; a probe found a decline followed by an
approval committing a Mission).

**Proposal.** "SHOULD receive the outcome of the first", keeping the
authentication check before any recorded outcome is returned, and the
unbounded MUST NOT. **Kept:** no duplicate Mission or grant. **Enforcer:**
the authorization server. **Lost:** an independent client cannot count on
recovering a lost authorization response. The reference keeps the
behavior; `base.approval.duplicate-delivery-outcome` and
`base.approval.duplicate-delivery-outcome-across-restart` stay tested at
SHOULD.

## 6. `purpose` as a mapping key: restore it

**Text.** Derivation: "A mapping MUST NOT select authority from an
instruction, goal, free-text task bounds or stated purpose", and its key
list excludes a member "that specification limits to refusals or
stricter treatment, such as a Mission Intent's `purpose`". Intent:
`purpose` "can contribute only to a refusal or stricter treatment". The
base itself says "a stated purpose yields entries only through such a
mapping", which allows it.

**Main.** "`purpose` is an opaque lookup key: a configured mapping can key
on it."

**Origin.** The processing plan Karl approved for execution (D1376) lists,
among its governance tests, "Map only verified structured inputs, never
`purpose`, goal or task bounds"; `772f8894e` in #2094 applied it. D1368
and D1374 allowed configured mappings, and no row decides `purpose`
itself.

**Assessment.** Not a universal security requirement. Derivation already
allows `scope`, `resource` and `target_resources` as keys, all supplied
by the client just as `purpose` is. `purpose` is a URI, not free text, so
the reason for excluding instructions, goals and task bounds does not
reach it. Whatever the key, the same safeguards hold: the server
configures the mapping, a key yields only the entries listed for it, the
approver sees concrete entries, and the decision fixes the Approved
Authority.

**Proposal.** Derivation lists Intent's `purpose` as an exact-match key
and drops it from the MUST NOT; Intent says `purpose` can key a
Derivation mapping and otherwise contributes only to refusal or stricter
treatment. Layer edit; the base is untouched. **Lost:** what the review
says the exclusion bought, that a client-supplied `purpose` cannot
select authority. A client can already select configured entries
through `scope` and `target_resources`, and a deployment that does not
want purpose keys leaves them out of its mapping.

## 7. Receiving-issuer release ordering: keep

**Text.** A receiving issuer "MUST order its final decision to release
each result with the revocation commit of the Mission's issuer", and if
"it cannot establish the state or that order, it MUST issue nothing".

**Origin.** D1368 (ruling) approved the cross-issuer exception, which
"enforces active state"; round 4 added the release check (D1388); D1409's
direction kept "revocation ordering"; D1417 kept the release-time check.

**Assessment.** Achievable, at a price. Extension Points forbids every
issuer, "including another issuer", to "issue a token under a Mission
that is not `active` at the instant of issuance", and Acceptance Window
opens with "Issuance stops when a Mission ends." At a second issuer,
knowing the state at the instant of release means ordering the release
with the Mission issuer's revocation commit; the Other Issuers MUST is
how a receiving issuer meets that universal limit, not an added policy.
Cross-Domain's "Coordinating a Release" defines the coordination: a
mutually authenticated decision endpoint, `commit` and `recover`
operations, and an authority that serializes each decision with
revocation. The price is that the Mission's issuer is an online
dependency of every receiving-issuer issuance, and a relationship that
redeems a signed grant locally, as RFC 7523 assertions are redeemed,
cannot issue Mission-bound tokens at the receiving issuer; its client
obtains them from the Mission's issuer instead.

Relaxing the ordering to an aged observation would also relax the
universal limit, a guarantee the review lists as necessary to the
minimum core, and it would still need a call to the Mission's issuer, so
it would not help local redemption either. The review also lists
cross-issuer issuance coordination among the valuable improvements. No
change.

## Couplings

- **2 and 3:** `DELETE` by identifier and RFC 7009 revocation together
  keep every Mission endable; keeping `DELETE` everywhere is also what
  lets item 5 soften.
- **3 and 4:** D1378's reason for removing the asynchronous family is the
  premise of 3.
- **1 and 7:** both carry the termination guarantee: 7 stops issuance at
  every issuer at the commit, and 1 bounds reliance after it.

## If approved

One commit per item on #2095, each with its ledger rows and tests, and
`normative_diff.py` against the current head: item 2 (Mission Record
Endpoint and metadata; the `GET` rows conditional), item 5 (one
sentence; two rows' strength), item 6 (Derivation and Intent; their
`purpose` rows). Items 1, 3, 4 and 7 need no edit. #2095 stays draft;
nothing merges to main.

## Rulings (D1452)

| # | Ruling | Effect on #2095 |
|---|---|---|
| 1 | Approved. The universal 300-second maximum stays; a profile may shorten it. | No edit. The number is now an owner ruling. |
| 2 | Rejected. `GET` and `DELETE` both stay mandatory. | No edit; the alignment edit proposed above is dropped. |
| 3 | Approved; the existing ruling is preserved. | No edit. |
| 4 | Approved; independently renewable delegation requires its own Mission. | No edit. |
| 5 | Approved with safeguards; the base-freeze exception is authorized. | Change (a): approval recovery semantics. |
| 6 | Approved with safeguards. | Change (b): configured `purpose` mappings. |
| 7 | Approved; the termination guarantee holds across issuers. | No edit. |

**Why item 2 was wrong.** R8 of the bounded-work framework requires an
authorized second party to determine whether the governing
authorization remains active. The base's own requirements table maps R8
to Mission Record Endpoint ("Read state by identifier before and after
ending"), which depends on `GET`. An optional `GET` would let an
implementation conform to the minimum core without meeting R8. This
assessment checked item 2 against main and against Extension Points but
not against the base's R-table. The minimum `GET` representation stays
small; signed reporting, provenance, commitments and richer disclosure
stay optional extensions.

**Item 5 safeguards.** A repeated decision MUST NOT create another
Mission or grant. The original decision remains final, a refusal
included. The server SHOULD return the original outcome during the
interaction's lifetime. Where recovery is unavailable, it refuses
without reauthorizing, extending or restoring the original credential.
Authentication and authorization checks stay mandatory before a
recorded outcome is disclosed. The reference keeps the stronger
behavior, and Commitments' corresponding wording is aligned.

**Item 6 safeguards.** An explicitly configured, exact-match URI
lookup. No inference from natural language. No authority from
`purpose` alone. Every resulting candidate stays subject to policy, the
Intent ceiling and approval. Changing `purpose` after approval cannot
alter approved authority. Outside configured derivation, `purpose` can
only restrict treatment. Intent, Derivation and the OAuth binding are
updated, with security considerations.
