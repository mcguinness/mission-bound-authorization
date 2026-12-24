---
title: "OAuth 2.0 Mission Commitments"
abbrev: "Mission Commitments"
category: std

docname: draft-mcguinness-oauth-mission-commitments-latest
submissiontype: IETF
workgroup: Web Authorization Protocol
number:
date:
consensus: true
v: 3
keyword:
 - oauth
 - mission
 - commitment
 - digest
 - JCS
 - integrity
venue:
  github: "mcguinness/mission-bound-authorization"
  latest: "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-commitments.html"

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  RFC4648:
  RFC6234:
  RFC6920:
  RFC7493:
  RFC7519:
  RFC7662:
  RFC8414:
  RFC8785:
  RFC9396:
  I-D.draft-mcguinness-oauth-mission-base:
    title: "OAuth 2.0 Mission"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-base.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026

informative:
  RFC6749:
  I-D.draft-mcguinness-oauth-mission:
    title: "Mission-Bound Authorization for OAuth 2.0"
    target: https://datatracker.ietf.org/doc/draft-mcguinness-oauth-mission/
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-liu-mcguinness-oauth-bounded-work:
    title: "OAuth 2.0 Bounded Work Authorization"
    target: https://datatracker.ietf.org/doc/html/draft-liu-mcguinness-oauth-bounded-work-00
    author:
      -
        ins: D. Liu
        name: Dapeng Liu
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026

--- abstract

OAuth 2.0 Mission fixes what was approved but gives no way to
check it later or to cite it compactly. This document defines a
commitment construction: a digest of a JSON value, separated by object
type and bound to an issuer. Other specifications can use the
construction on its own. With it, this document defines commitments as
a layer on OAuth 2.0 Mission: an authority commitment over a Mission's approved authority;
an entry commitment that cites one approved entry; and an approval
event identifier that keeps one approval from creating two Missions.
The commitments are provenance, disclosed only to authorized parties,
and add requirements to the base without relaxing any.

--- middle

# Introduction {#introduction}

OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}}, the Mission base this
document extends, records one approval of authorization details
{{RFC9396}} and governs every token issued under it. It fixes the
Approved Authority when the Mission is created, but gives no party a compact value to check the
approved authority against, a way to cite one approved entry, or an
identifier for the approval event itself.

This document defines:

- the commitment construction ({{construction}}), which other
  specifications can use without the Mission Commitments layer
  ({{conformance}});
- `authority_hash`, the authority commitment over the Approved
  Authority ({{authority-commitment}});
- the entry commitment, which cites one approved entry
  ({{entry-commitment}});
- `approval_event_id`, which identifies the approval event and keeps a
  retried approval from creating a second Mission ({{approval-event}});
- the rules other specifications follow to define further commitments
  ({{other-commitments}}); and
- how a client confirms that a Mission carries these facts
  ({{confirming}}).

The commitments are provenance and grant no authority. This document
adds requirements to its base and relaxes none. The construction, the
`typ` values this document defines, and the members `authority_hash`
and `approval_event_id` are intended to match those of Mission-Bound
Authorization for OAuth 2.0
{{I-D.draft-mcguinness-oauth-mission}} and to produce the same bytes for
the same inputs; this document's definitions govern. That document
builds on these definitions, and a Mission created under this document
alone does not conform to it.

## Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

This document uses the terms authorization server and client from
{{RFC6749}}, and authorization details from {{RFC9396}}.

Mission base:
: OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}}. This document uses its
  terms Mission, Mission Identifier, Mission Record, Approved
  Authority, and Mission-bound token, and its extension points for
  record members, introspection `mission` members, and Mission Record
  endpoint response members.

Commitment:
: A prefixed string, such as `sha-256:` followed by an encoded digest,
  that commits to exactly one byte sequence.

Anchor:
: A commitment made with the envelope construction of
  {{construction}}.

# Conformance {#conformance}

This document has two conformance scopes:

Commitment construction:
: {{construction}} and its subsections, with the terms of
  {{terminology}}. It defines no Mission behavior and does not depend
  on the Mission base.

Mission Commitments:
: Every provision of this document, the commitment construction
  included. Where this document speaks of implementing this document,
  it means this scope.

A specification MAY use the commitment construction defined in this
document independently of the Mission Commitments layer. Such use does
not require implementation of the authority commitment, entry
commitment, approval event identifier, disclosure, or authorization
server metadata provisions of this document, except where the using
specification explicitly requires them.

# The Commitment Construction {#construction}

A party implements this construction when a specification it
implements uses it. A specification that uses the construction states
what that specification commits, under which `typ`, and where the
anchor is carried. An anchor is unsalted, so a specification that
commits an object with little entropy also states who may see its
anchor ({{privacy}}).

An anchor over a JSON value is computed as follows:

1. Construct the envelope, where `typ` names the kind of object
   committed, `iss` is the issuer identifier of the party that makes
   the commitment, unless the specification using the construction
   names another, such as the issuer an object's own format defines,
   and `value` is the object:

   ~~~
   { "typ": "<object type>", "iss": "<issuer>", "value": <object> }
   ~~~

2. Canonicalize the envelope with JCS {{RFC8785}}.
3. Compute SHA-256 {{RFC6234}} over the canonical bytes.
4. Encode the result as `sha-256:` followed by the base64url encoding
   of the digest, without padding ({{RFC4648}}).

The `typ` value separates object types, so a digest of one kind of
object cannot stand for another. The `iss` binding keeps a committed
object from being transplanted from one authorization server to
another. A specification that commits an object defines its `typ`
value, which MUST be a collision-resistant name, for example a short
name prefixed within a namespace the defining specification controls,
following the Collision-Resistant Name guidance of
{{Section 2 of RFC7519}}. Anchor `typ` values with the `mission-`
prefix form a namespace that this document lists ({{namespace}});
there is no IANA registry of `typ` values.

## Canonicalization {#canonicalization}

JCS alone leaves gaps that two implementations could fill differently.
These rules close them, for computing an anchor and for comparing
committed values:

- The committed `value` is exactly the object the authorization server
  recorded, so an auditor reproduces the anchor from the record alone.
- JCS does not reorder arrays, and no sorting is defined, so array
  order is significant. The authorization server presents each
  committed array in its recorded order wherever it emits it.
- URI values are committed and compared byte for byte, with no
  normalization, unless a type defines a normalization for a
  comparison of its own; anchor computation is always byte-exact over
  the recorded values.

## Input and Algorithm {#algorithm}

Every committed value and its envelope are I-JSON {{RFC7493}} data, as
{{Section 3.1 of RFC8785}} requires. The party computing or verifying
an anchor MUST reject input that is not I-JSON rather than adapt it,
and MUST parse received JSON with a parser that rejects duplicate
member names. The anchor is over the parsed data, not the source text,
so a value that needs exact decimal or large-integer semantics is
carried as a string.

`sha-256` is mandatory to implement for a party that computes anchors,
and is the only algorithm defined. A new algorithm enters only through
a new prefix that a specification using this construction defines, named from the
Named Information Hash Algorithm Registry {{RFC6920}}, and there is no
negotiation. A verifier MUST reject an anchor whose prefix it does not
recognize, so a later algorithm cannot be used to downgrade. A
specification that introduces a new prefix defines where a parallel
anchor is carried, how the old and new values are shown to commit to
the same object, producer and verifier behavior while both are in use,
and the transition; it never changes an anchor already made, including
an implied value.

## Other Commitments {#other-commitments}

A specification can commit its own objects with this construction. It
defines a new `typ` value under the naming rule of {{construction}};
{{namespace}} lists every anchor `typ` value with the `mission-`
prefix.

A commitment can take one of three forms, and a specification that
defines one states which:

- **Anchor**: the envelope construction of {{construction}}. A
  commitment over an object governed outside the authorization server,
  such as an organizational policy, uses the issuer that the object's
  format defines, so the object commits identically wherever it is
  recorded.
- **Canonical-object digest**: the `sha-256:` digest of the JCS form of
  a JSON object without the envelope, where the protocol context
  already fixes what is committed.
- **Raw-octet digest**: the `sha-256:` digest of an exact octet
  sequence the specification defines, such as an artifact as
  exchanged.

The input and algorithm rules of {{algorithm}} bind all three forms,
including the rules for a new algorithm prefix, and the I-JSON rule
binds the two JSON forms.

## The mission- Namespace {#namespace}

This document lists every anchor `typ` value with the `mission-`
prefix. Other identifiers that share the prefix, such as JOSE `typ`
header values and media types, are not anchor `typ` values and are not
listed. Each entry gives the exact value, the specification that
defines it, and the object it commits. A listed value never changes
and is never reused for another object, so anchors and test vectors
computed under it stay valid. The values `mission-intent`,
`mission-authority-set`, `mission-authority-entry`, and
`mission-proposed-authority`, which OAuth 2.0 Mission Intent,
Derivation, and this document define, commit the same objects as the
same values of Mission-Bound Authorization for OAuth 2.0
{{I-D.draft-mcguinness-oauth-mission}}, so an anchor computed under
either document verifies under the other.

| Value | Defined by | Committed object |
|---|---|---|
| `mission-activation-policy` | draft-mcguinness-mission-approval-governance | an activation policy snapshot: its media type and exact bytes |
| `mission-approval-context-v1` | draft-mcguinness-mission-approval-governance | the approval context manifest |
| `mission-approval-context-v2` | draft-mcguinness-mission-approval-governance | none: reserved as the wrong value of that document's wrong-`typ` test vector |
| `mission-approval-policy` | draft-mcguinness-mission-approval-governance | an approval policy snapshot: its media type and exact bytes |
| `mission-authority-ceiling` | draft-mcguinness-oauth-mission-progressive | an authority ceiling and its drawdown policy |
| `mission-authority-entry` | draft-mcguinness-oauth-mission-commitments | one entry of the approved authority, as recorded |
| `mission-authority-set` | draft-mcguinness-oauth-mission-commitments | the approved authority, as recorded |
| `mission-consent-disclosure` | draft-mcguinness-oauth-mission-consent-evidence | the consent disclosure object |
| `mission-creation-fingerprint` | draft-mcguinness-oauth-mission-expansion | a creation operation fingerprint |
| `mission-delegation-chain` | draft-mcguinness-oauth-mission-cross-org-delegation | an ordered chain of compact JWS delegation tokens |
| `mission-derivation-entries` | draft-mcguinness-mission-audit | the `authorization_details` of an issued token |
| `mission-intent` | draft-mcguinness-oauth-mission-intent | the approved Mission Intent |
| `mission-intent-evidence` | draft-mcguinness-oauth-mission | one submission evidence entry, as presented |
| `mission-origin-subject` | draft-mcguinness-mission-runtime-evidence | an origin principal: the closed `{iss, sub}` object |
| `mission-policy-view` | draft-mcguinness-mission-runtime | a materialized policy view manifest |
| `mission-proposed-authority` | draft-mcguinness-oauth-mission-derivation | the submitted `authorization_details`, as recorded |
| `mission-shaping-evidence` | draft-mcguinness-mission-shaping | a shaping evidence object |
| `mission-substrate-context` | draft-mcguinness-mission-substrate | the context object of that document's illustrative worked example |
| `mission-submission-evidence-v1` | draft-mcguinness-mission-approval-governance | the recorded `submission_evidence` array |
| `mission-template` | draft-mcguinness-oauth-mission-template | a Mission Template |
| `mission-unwind-plan` | draft-mcguinness-mission-orchestration | a step's unwind plan |
| `mission-work-product-provenance` | draft-mcguinness-oauth-mission-work-products | a work product's provenance object |
{: title="Anchor typ values with the mission- prefix"}

The change controller of this document, its author until a working
group adopts it, maintains this list. A specification adds a value by
asking in the public issue tracker of this document's repository,
giving the value, its defining specification, and the committed
object, and the next revision of this document lists it. A
specification that does not use this list names its `typ` values in a
namespace it controls ({{construction}}).

# The Authority Commitment {#authority-commitment}

`authority_hash` is the anchor with `typ` `mission-authority-set` and
`value` the Approved Authority, as the JSON array of entries the
Mission records. The authorization server computes it when the
approval decision commits, and it is fixed with the Mission like the
base's other facts:

`authority_hash`:
: OPTIONAL. A string: the authority commitment. A Mission that does not
  record it has an implied value: the anchor computed over its recorded
  Approved Authority, with `iss` the Mission's issuer. A recorded value
  MUST equal the implied value.

An authorization server
that implements this document MUST refuse `authorization_details` that
is not I-JSON {{RFC7493}}, or that has duplicate member names, with
`invalid_authorization_details` ({{RFC9396}}), so that what it records
can be committed.

An authorization server that emits or verifies a Mission's
`authority_hash` MUST resolve it, recorded or implied, from the
Mission's recorded Approved Authority: never from the subset a token
carries, a projection it serves, or authority narrowed after approval.

This document applies to every Mission that an authorization server
implementing it creates: each records `approval_event_id`
({{approval-event}}) and may record `authority_hash`.

`authority_hash` commits authority, not a Mission. Two Missions that
approve byte-identical authority share it, so a party MUST NOT use it
as a Mission Identifier or as a replay or idempotency key.

# The Entry Commitment {#entry-commitment}

The entry commitment is the anchor with `typ` `mission-authority-entry`,
`iss` the Mission's issuer, and `value` one entry of the Approved
Authority exactly as recorded. A specification that cites an approved
entry by digest, such as a decision record naming the entry it
evaluated, computes it this way.

Entries with identical canonical envelopes have the same entry
commitment, and within one Mission they are one entry for every
purpose that selects by it. Because the envelope binds the issuer and
not the Mission, a protocol that uses the entry commitment to select or
cite an entry MUST also bind the Mission's issuer and Mission
Identifier, directly or through an integrity-protected object that
carries them.

# The Approval Event {#approval-event}

`approval_event_id` identifies the approval event that created a
Mission. It is fixed with the Mission:

`approval_event_id`:
: REQUIRED. A string, unique among the authorization server's
  Missions: the identifier of the approval event that created this
  Mission.

It is the approval's idempotency key: the authorization server
recognizes a retried or duplicate delivery of one approval decision,
such as a replayed callback or a double-submitted consent form, by it,
and answers as its base specifies: never a second Mission or a second
grant, the first decision kept final, and its outcome returned where
the authorization server can return it
({{I-D.draft-mcguinness-oauth-mission-base}}).

The authorization server:

- MUST allocate `approval_event_id` itself, and MUST NOT derive it from
  a value a client supplies or can reuse;
- MUST allocate it before the decision commits and bind it to the
  approval interaction, never to a `request_uri` or another value the
  client supplies; and
- MUST NOT create a Mission from a decision delivered after the
  interaction's lifetime, and retains the identifier for at least that
  lifetime.

# Disclosure {#disclosure}

An issuer MUST NOT put `authority_hash`, an entry commitment, or
`approval_event_id` in an access token or in a token or grant that
carries the Mission to another issuer. A resource server enforces the authorization
details the token carries. A receiving issuer checks the authority
it receives without requiring the Mission's `authority_hash`.

A specification defining a delegation chain that a verifier validates
without contacting the Mission Issuer MAY require `authority_hash` in
the `mission` claim of each token in that chain as a lineage anchor.
This exception does not extend to an access token projected from the
chain.

An introspection response {{RFC7662}} for a Mission-bound token MAY
carry `authority_hash` and `approval_event_id` as members of its
`mission` member, and the Mission Record endpoint's `GET` response MAY
carry them, each under the base's rule for disclosing Mission facts
({{I-D.draft-mcguinness-oauth-mission-base}}). A party that holds the Mission's recorded Approved Authority
verifies `authority_hash` by recomputing it.

# Confirming the Commitments {#confirming}

A client that relies on this document's facts for a Mission confirms
them for that Mission. It reads the Mission's `approval_event_id`,
where the authorization server authorizes it to, from the Mission
Record endpoint's `GET` response or from an introspection response for
a token issued under the Mission ({{disclosure}}). Every Mission an
implementing authorization server creates records `approval_event_id`
({{approval-event}}), so its presence confirms that the Mission was
created under this document. A client that cannot read it does not
rely on this document's facts for that Mission
({{I-D.draft-mcguinness-oauth-mission-base}}, Section "Extension
Points").

# Use by Other Layers {#composition}

A layer that roots a Mission in an earlier approval, such as standing
consent, refers to that approval through `approval_event_id` and to its
consented authority through `authority_hash`.

# Authorization Server Metadata {#metadata}

This document defines one authorization server metadata parameter
{{RFC8414}}:

`mission_commitments_supported`:
: A boolean. `true` declares that the authorization server implements
  this document. Absent means `false`. It shows only that this
  document is implemented, not that a particular Mission carries its
  facts, which a client confirms for each Mission ({{confirming}}).

An authorization server MUST NOT advertise `mission_commitments_supported`
solely because it implements the commitment construction.

# Security Considerations {#security}

**What a commitment proves.** An anchor proves that a recorded object
is the one committed. It does not prove that the authority serves the
task, that the approval was proper, or that the Mission is active. An
anchor commits bytes, not meaning: a party relies on an anchor only for
an object whose canonical form it reproduces.

**Domain separation and transplant.** The `typ` member keeps a digest
of one kind of object from standing for another, and the `iss` member
keeps a committed object from being transplanted from one issuer to
another.

**Canonicalization.** Rejecting duplicate member names and non-I-JSON
input before canonicalization, and committing over parsed data, keeps
two parties from computing different digests for what they believe is
the same object ({{algorithm}}).

**Algorithm downgrade.** A verifier rejects an unknown prefix, and no
negotiation exists, so a weaker algorithm cannot be substituted.

**Not an identifier.** `authority_hash` and the entry commitment repeat
across Missions with identical content ({{authority-commitment}},
{{entry-commitment}}). `approval_event_id` is the identifier that keeps
a replayed approval from creating a second Mission ({{approval-event}}).

# Privacy Considerations {#privacy}

The anchors are unsalted: a party that holds or guesses a candidate
object can confirm it against the commitment, so an anchor over an
object with little entropy, such as a small authority set or a short
description of a task, discloses it to every party that can see the
anchor ({{construction}}).

Under the Mission Commitments layer, the authorization server discloses
each commitment only to a caller authorized for it ({{disclosure}}).
`approval_event_id` and `authority_hash` let a party that sees several
of them correlate Missions; the same disclosure rule bounds that.

# IANA Considerations {#iana}

The Change Controller for the registrations in this section is the IETF.

This document requests registration of `mission_commitments_supported`
in the "OAuth Authorization Server Metadata" registry, Reference
{{metadata}}.

This document requests registration of `authority_hash` and
`approval_event_id` in the "OAuth Mission Members" registry
({{I-D.draft-mcguinness-oauth-mission-base}}), as Mission Record members that also appear in the
introspection `mission` member and the endpoint's response, Reference
{{authority-commitment}}. It defines no registry of `typ` values.

--- back

# The Bounded Work Framework's Requirements {#bounded-work-mapping}
{:numbered="false"}

This appendix is informative. The framework for approved bounded work
{{I-D.draft-liu-mcguinness-oauth-bounded-work}} requires that what was
approved is fixed (R2) and that a second party can relate a credential
to its authorization (R7). The base fixes the approved entries and supplies the association.
A realization also identifies the work and its accountable approver. With this document, an
auditor can also verify the fixed authority against `authority_hash`,
and a record can cite one approved entry by its entry commitment. The
other requirements are met as the base meets them.

# Test Vectors {#test-vectors}
{:numbered="false"}

These vectors let an implementation check its construction byte for
byte. All use the issuer `https://as.example.com`. Each canonical-bytes block is
one line of JCS output, wrapped here for layout only: removing the line
breaks, and adding nothing, recovers it. JCS sorts member names and
keeps array order.

`authority_hash`, over this Approved Authority:

~~~ json
[
  { "type": "payment_initiation",
    "actions": ["initiate", "status"],
    "locations": ["https://pay.example.com"],
    "instructedAmount": { "currency": "EUR", "amount": "123.50" } },
  { "type": "account_information",
    "actions": ["read"],
    "locations": ["https://bank.example.com"] }
]
~~~

Canonical bytes of the envelope:

~~~ text
{"iss":"https://as.example.com","typ":"mission-authority-set","val
ue":[{"actions":["initiate","status"],"instructedAmount":{"amount"
:"123.50","currency":"EUR"},"locations":["https://pay.example.com"
],"type":"payment_initiation"},{"actions":["read"],"locations":["h
ttps://bank.example.com"],"type":"account_information"}]}
~~~

~~~ text
authority_hash = sha-256:l28eepFYHmeoPsJG4KFJKkuRXBIoBkTFZ9LyObcZ_GA
~~~

The same two entries in the opposite order commit differently, since
array order is significant:

~~~ text
authority_hash = sha-256:E69LywJT-8huema6dMmzsOmKp-dkDjBl1JkJXEY2lXI
~~~

The entry commitment, over the second entry:

~~~ text
{"iss":"https://as.example.com","typ":"mission-authority-entry","v
alue":{"actions":["read"],"locations":["https://bank.example.com"]
,"type":"account_information"}}
~~~

~~~ text
entry_commitment =
  sha-256:ux5wiHfA9kf19LqMASpI4oRUiK-LogZ5twwjKC95WXE
~~~

# Document History {#document-history}
{:numbered="false"}

\[\[ To be removed from the final specification ]]

-00

- Initial version: a commitment construction that other specifications
  can use without this layer, with the list of anchor `typ` values with
  the `mission-` prefix; and, layered on a Mission base, the authority
  and entry commitments and the approval event identifier.
- A client confirms the commitments for each Mission through
  `approval_event_id`; the metadata member shows implementation only.
- A delegation chain verified without contacting the Mission Issuer
  may carry `authority_hash` on its tokens as a lineage anchor; an
  access token projected from the chain does not.
