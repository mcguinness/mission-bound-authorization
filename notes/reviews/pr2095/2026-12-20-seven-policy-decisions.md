# #2095: the seven policy decisions, one at a time

Review of the seven decisions that Karl's pasted review of 2026-12-20
(D1449) asked to revisit individually. Text read at `90406128d`; the
drafts are unchanged since `b1cae5ab9`, the head that review compared.
Proposals only: nothing here is applied, and the base edits among them
need an explicit go that lifts D1435's "No base edits" for that item.

The test, from that review: can an independent OAuth specification
adopt Mission solely to obtain bounded authority, lifetime and
termination guarantees, without also adopting implementation choices
unrelated to those guarantees?

## Summary

| # | Decision | Where | Binds | Origin | Recommendation |
|---|---|---|---|---|---|
| 1 | 300-second acceptance window | base, Acceptance Window | every AS and RS | applied without a ruling (D1377); D1438 restates its meaning | Keep; rule the number |
| 2 | Mandatory Mission Record endpoint | base, Mission Record Endpoint and metadata | every AS | owner ruling D1368 (base owns read and revoke by ID) | Make conditional |
| 3 | Refresh-token revocation ends the Mission | base, Lifecycle | every AS with `refresh` Missions | owner rulings D1368, D1378, D1380 (cost accepted) | Keep |
| 4 | No asynchronous delegated refresh family | base, Lineage and Extension Points | only where delegation is defined | owner ruling D1378 | Keep; Child Delegation is the profile |
| 5 | Repeated approval gets the first outcome | base, Approval and Creation | every AS | pasted direction D1394, D1396, D1406 | Soften to SHOULD |
| 6 | `purpose` cannot key a mapping | Derivation and Intent layers | only with Derivation | #2094 commit `772f8894e`; no ruling found | Restore as a key |
| 7 | Receiving issuer orders release with revocation | base, Other Issuers | only where an issuer relationship is defined | D1368 exception; release check D1388; pasted direction D1409, D1417 | Move ordering to Cross-Domain and Issuance Grant |

Items 1, 2, 3 and 5 bind every authorization server, so the test applies
to them in full. Items 4 and 7 bind only a specification that defines
delegation or an issuer relationship. Item 6 is a layer rule, outside
the base freeze.

## 1. The 300-second window: keep, and rule the number

**Text.** The window "lasts at most 300 seconds", including propagation,
observation age and clock tolerance. Every Mission JWT's lifetime stays
within it. A specification may select a shorter window and define how
parties learn it; "Without such an agreement the client can rely only on
the upper bound above."

**Main.** Termination latency is deployment-declared; derived tokens
SHOULD be short-lived, with no number.

**Origin.** D1377 applied it "as recommended, not as owner rulings". D1438
(Karl's review) states that "The 300-second window is a maximum exposure
after termination and never additional authorized lifetime", but no row
rules on the value.

**Assessment.** The number is the termination guarantee itself, not an
implementation choice next to it. Without a fixed maximum, a client or
resource server from another vendor has nothing to rely on unless a
profile publishes a value, which needs a discovery member (D1435: no new
OAuth extensions). The authorization server alone enforces it for JWTs
by capping lifetime; a locally validating resource server changes
nothing; an introspecting one bounds its cache.

**Cost of keeping.** Mission JWTs live at most 300 seconds, so clients
refresh more often, and a resource server that caches introspection
longer cannot rely on Missions. Both follow from having a bound at all.

## 2. The Mission Record endpoint: make it conditional

**Text.** "An authorization server that implements this document offers
a Mission Record endpoint", with `GET` and `DELETE`, three authorization
modes, a client-authenticated `DELETE` for operators "when token issuance
is unavailable", and uniform 404s. Metadata makes
`mission_record_endpoint` "REQUIRED when `mission_supported` is `true`,
and wherever an advertised extension or profile that issues Missions
requires the endpoint." Ten `base.management.*` rows and
`base.metadata.record-endpoint` are unconditional.

**Main.** No record endpoint in the core; read and revoke by identifier
lived in the optional Status and Lifecycle companion.

**Origin.** D1368 (owner ruling): "the base owns read-by-ID and
revoke-by-ID"; "the record endpoint is for an operator acting by Mission
ID". D1409 made `DELETE` the ending mechanism for a client whose Mission
has no refresh token.

**Defect.** The two sections disagree for a server that implements only a
profile that does not require the endpoint: Mission Record Endpoint says
it offers the endpoint, Authorization Server Metadata lets it leave the
endpoint unadvertised, and each Mission's URL is formed from the
advertised value. Such a server can conform with an endpoint nobody can
locate. Either direction fixes this; the test picks the conditional one.

**Assessment.** Only `DELETE` serves a guarantee, and only for a client
with no refresh token to revoke (`grant` and `none`). `GET` serves
inspection: Status's signed read, the PDP. "Revocation never depends on a
read."

**Proposal.** The authorization server offers the endpoint when it
creates a Mission whose renewal form is not `refresh`, or when a
specification it implements requires one, and advertises it wherever it
offers it. Where offered, both operations act as now, and any
specification that reads or revokes by identifier still does so through
it. W2 is unaffected: Status's signed read is a representation at this
endpoint, discovered from `mission_record_endpoint`, so a server that
advertises Status offers it.

**Kept:** every client has a standard way to end its own Mission (RFC 7009
for `refresh`, `DELETE` otherwise); by-ID operations keep one route.
**Enforcer:** the authorization server. **Lost:** an operator or
governance tool can no longer assume a by-ID read or revoke at every
Mission authorization server, including the operator `DELETE` when
issuance is down; it reads metadata. The management rows become
conditional; no test changes.

## 3. Refresh-token revocation ends the Mission: keep

**Text.** A client "ends its own `refresh` Mission by revoking any
refresh token of its lineage", and the authorization server MUST accept
it at an advertised RFC 7009 endpoint. Revoking an access token alone
does not end it, unless the server also revokes the refresh token as
RFC 7009 Section 2.1 permits.

**Main.** Deployment policy, disclosed by a deployment that couples them.

**Origin.** D1368: "keep the MUST (RFC 7009, advertised
`revocation_endpoint`)". D1380: "Costs accepted: ... an RFC 7009
revocation of any one ends the Mission."

**Assessment.** Revoking one credential does not end all work: an access
token's revocation does not. Revoking a refresh token does, because for a
`refresh` Mission the lineage is its only renewal. This is the client's
one standard ending for a `refresh` Mission, and it uses an endpoint
OAuth clients already have. Under main's model an independent client has
no dependable way to stop the work, which is the review's own "Why".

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

**Origin.** D1378 (owner ruling): remove the family, and "keep
disconnected delegation as a future extension design problem outside the
minimum core".

**Assessment.** The answer to the question is yes, as a new Mission, and
the family already defines it. Child Delegation creates a Child Mission
with its own identifier and grant lineage (a refresh token where its
form is `refresh`), a strict subset of the parent that cannot outlive it,
and cascade termination when the parent ends. Under the same Mission,
no profile can define it, and that is the point: D1378's reason ("every
refresh token under a Mission belongs to its grant lineage, so ending the
Mission reaches every credential derived from it") is what makes item 3 a
complete ending. No change.

## 5. Repeated approval gets the first outcome: soften to SHOULD

**Text.** "A retried or duplicate delivery of one approval decision
within the approval interaction's lifetime MUST receive the outcome of
the first, the same response or the same refusal." Then: it "MUST NOT
create a second Mission or yield a second grant."

**Main.** Only the second rule: a repeat MUST NOT create a second
Mission; each creation path answers a repeat its own way.

**Origin.** Pasted directions, not rulings: D1394 (round 10), applied
verbatim in D1396; D1406 kept "the bounded approval-recovery MUST".

**Assessment.** The second sentence protects bounded authority. The first
protects availability: a client whose authorization response was lost
can still receive its code. Without it, the approver approves again and
the first Mission is inert, since no credential under it was delivered,
until its `expires_at`. Meeting the first sentence costs real machinery
unrelated to the three guarantees: authorization responses that carry
codes stored at rest for the interaction's lifetime, a sweep, and
per-interaction serialization of decisions (D1394, D1395; a probe found
a decline followed by an approval committing a Mission).

**Proposal.** "SHOULD receive the outcome of the first", keeping the
authentication check before any recorded outcome is returned, and the
unbounded MUST NOT. **Kept:** no duplicate Mission or grant. **Enforcer:**
the authorization server. **Lost:** an independent client cannot count on
recovering a lost authorization response. The reference keeps the
behavior; `base.approval.duplicate-delivery-outcome` stays tested at
SHOULD. No defect supports this edit: it rests on the test alone.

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

**Origin.** Introduced in #2094 by `772f8894e` (2026-12-13); D1368 and
D1374 allowed configured mappings, and no row rules on `purpose`.

**Assessment.** Not a security requirement. Derivation already allows
`scope`, `resource` and `target_resources` as keys, all supplied by the
client just as `purpose` is. `purpose` is a URI, not free text, so the
reason for excluding instructions, goals and task bounds does not reach
it. Whatever the key, the same safeguards hold: the server configures
the mapping, a key yields only the entries listed for it, the approver
sees concrete entries, and the decision fixes the Approved Authority.

**Proposal.** Derivation lists Intent's `purpose` as an exact-match key
and drops it from the MUST NOT; Intent says `purpose` can key a
Derivation mapping and otherwise contributes only to refusal or stricter
treatment. Layer edit; the base is untouched. **Lost:** nothing in the
guarantees; a deployment that does not want purpose keys leaves them out
of its configuration.

## 7. Receiving-issuer release ordering: move it to the profiles

**Text.** A receiving issuer "MUST order its final decision to release
each result with the revocation commit of the Mission's issuer", and if
"it cannot establish the state or that order, it MUST issue nothing".
`base.receiving-issuer.release-order` is a capability-gated MUST,
partial.

**Origin.** D1368 approved the cross-issuer exception ("enforces active
state"); round 4 added the release check (D1388); D1409's pasted
direction kept "revocation ordering"; D1417 kept the release-time check.

**Assessment.** Achievable, but only through a synchronous commit with
the Mission's issuer at every release. Cross-Domain's "Coordinating a
Release" defines one: a mutually authenticated decision endpoint,
`commit` and `recover` operations, and an authority that serializes each
decision with revocation. That makes the Mission's issuer an online
dependency of every receiving-issuer issuance. A relationship that
redeems a signed grant locally, as RFC 7523 assertions are redeemed,
cannot satisfy the base at all. That is the freeze ground: an independent
specification cannot build that relationship on the base.

**Proposal.** The base keeps: establish from the Mission's issuer that
the Mission is active at redemption and at each later issuance, issue
nothing otherwise, and expire every issued token within the acceptance
window counted from that observation. Acceptance Window already requires
that "A specification that defines an issuer relationship keeps every hop
within the same window." Cross-Domain and Issuance Grant keep the strict
ordering they already define. **Kept:** termination is bounded by the
window at every hop. **Enforcer:** the receiving issuer (expiry cap) and
the resource server (window refusal). **Lost:** the base no longer
guarantees that no receiving issuer releases a token after the Mission's
issuer commits revocation; such a token is refused at every resource
server by the window's end. This reverses part of D1409's direction.

## Couplings

- **2 and 3** together give every client one standard way to end its own
  Mission. If 2 becomes conditional, 3 has to stay.
- **3 and 4:** D1378's reason for removing the asynchronous family is the
  premise of 3.
- **1 and 7:** if 7 relaxes ordering, the window becomes the only bound
  on cross-issuer exposure, which makes the fixed number in 1 carry more
  weight.

## If approved

One commit per item on #2095, each with its ledger rows and tests, and
`normative_diff.py` against the current head: item 2 (two sections, 11
rows conditional), item 5 (one sentence, one row's strength), item 6
(Derivation and Intent, their `purpose` rows), item 7 (one bullet, a new
base row, the ordering rows in Cross-Domain and Issuance Grant). Items 1,
3 and 4 need no edit. #2095 stays draft; nothing merges to main.
