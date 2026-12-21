---
title: "OAuth 2.0 Mission Intent"
abbrev: "Mission Intent"
category: std

docname: draft-mcguinness-oauth-mission-intent-latest
submissiontype: IETF
workgroup: Web Authorization Protocol
number:
date:
consensus: true
v: 3
keyword:
 - oauth
 - mission
 - intent
 - rar
venue:
  github: "mcguinness/mission-bound-authorization"
  latest: "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-intent.html"

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  I-D.draft-mcguinness-oauth-mission-commitments:
    title: "OAuth 2.0 Mission Commitments"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-commitments.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  RFC3339:
  RFC5646:
  RFC6749:
  RFC7009:
  RFC7662:
  RFC8414:
  RFC8259:
  RFC8693:
  RFC8707:
  RFC9101:
  RFC9126:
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

OAuth 2.0 Mission records one approval of authorization details
as a Mission and governs the tokens issued under it, but records
nothing about the work the authority is for. This document adds a
Mission Intent, a client-authored description of the task, to it. The
client submits the Intent with the Mission request; the authorization
server presents it to the resource owner beside the authority, bounds
the approved authority's resources and lifetime by it, records it with
the Mission under an integrity anchor, and confirms in the token
response that it was bound. The Intent describes and narrows and never
supplies authority, and this document adds requirements to its base
without relaxing any.

--- middle

# Introduction {#introduction}

OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}}, the Mission base this
document extends, records one approval of authorization details
{{RFC9396}} as a Mission and governs every token issued under it
through a grant lineage and a Mission Record endpoint. It records
what was approved, not what the work is.

This document adds that description, a Mission Intent, to the base:

- the client submits the Intent with the base's Mission request
  ({{request}});
- the Intent bounds the approved authority's resources and the
  Mission's lifetime ({{ceiling}});
- the authorization server presents the Intent to the resource owner
  beside the authority it will approve ({{approval}});
- the Intent and the approved authority are recorded with the Mission,
  each under an integrity anchor ({{record}}); and
- the token response confirms that the Intent was bound
  ({{confirming}}).

The Intent describes and narrows; it never supplies authority. The
approved authority comes from the `authorization_details` the client
requested, or, where its base admits derived authority, from the
candidate entries a trusted mapping yields ({{request}}); the Intent's
ceiling bounds both ({{ceiling}}). This document adds requirements to its base and
relaxes none: token issuance, the subset rule, issuance gating, and
resource server enforcement are the base's.
What this document records reaches a resource server only through
introspection, to a caller the authorization server authorizes
({{disclosure}}).

This document defines the Mission Intent and the Submission envelope,
and computes `intent_hash` ({{intent-hash}}) with the commitment
construction of OAuth 2.0 Mission Commitments
({{I-D.draft-mcguinness-oauth-mission-commitments}}, Section "The
Commitment Construction"). This document requires only that document's
Commitment construction scope, not its Mission Commitments layer. The
members and names of the Intent and the Submission envelope are
intended to match those of Mission-Bound Authorization for OAuth 2.0
{{I-D.draft-mcguinness-oauth-mission}}; this document's definitions
govern. A Mission created under this document has its base's record,
lifecycle, and tokens.

## Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

This document uses the terms authorization server, client, resource
owner, and access token from {{RFC6749}}, and authorization details
from {{RFC9396}}.

Mission base:
: OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}}. This document uses its
  terms Mission, Mission Identifier, Mission Record, Approved Authority,
  and Mission-bound token, and its extension points for a request
  parameter recorded at approval, record members, token response
  members, introspection `mission` members, and Mission Record endpoint
  response members.

Mission request:
: A request that asks the base to create a Mission ({{I-D.draft-mcguinness-oauth-mission-base}}):
  an authorization request carrying `mission_expires_in`, or the
  request a creation path defines.

Mission Intent:
: The JSON object describing the task ({{envelope}}).

Submission envelope:
: The JSON object that carries a Mission Intent, with optional
  evidence ({{envelope}}).

Intent-bound Mission:
: A Mission created under this document.

# Requesting an Intent-Bound Mission {#request}

A client requests an Intent-bound Mission by adding the `mission_intent`
parameter to its base's Mission request, which also carries
`authorization_details` unless the path admits derived authority.
The parameter carries a Submission envelope ({{envelope}}). On the
base's authorization request the client MUST send it through a
Pushed Authorization Request {{RFC9126}}, in one of two forms:

1. the form-encoded `mission_intent` parameter of the pushed request,
   whose value is the UTF-8 JSON {{RFC8259}} serialization of the
   Submission envelope; or
2. a `mission_intent` claim, whose value is the Submission envelope
   object itself, inside a signed Request Object {{RFC9101}} that is
   pushed. When the pushed request carries a Request Object, the
   authorization server MUST refuse a `mission_intent` outside it with
   `invalid_request`.

The authorization server MUST refuse, with `invalid_request`, a
`mission_intent` on a front-channel authorization request that does not
use a pushed `request_uri`, and ignores one on the request that redeems
a `request_uri`. It MUST refuse, with `invalid_request`, a request that
carries `mission_intent` but is not a Mission request of its base. Its
base governs a Mission request without `authorization_details`
({{I-D.draft-mcguinness-oauth-mission-base}}, Section "Requesting a
Mission").

## Other Creation Paths {#other-paths}

A specification defining another creation path under {{I-D.draft-mcguinness-oauth-mission-base}}
MAY define direct submission of the same envelope at the path's
back-channel endpoint. It MUST specify how support is advertised,
how the server binds the envelope, requested lifetime and authority
inputs to the requesting client and its pending request, and how
it prevents their replacement at approval or redemption. The client
MUST use that submission only where the server advertises the path
with Intent support. The server applies the same processing order,
ceilings, presentation, recording and confirmation rules. An
authorization request that leads to deferred approval still uses
PAR. No path accepts an Intent from the front channel.

## The Submission Envelope {#envelope}

The Submission envelope is a JSON object with exactly these members:

`intent`:
: REQUIRED. The Mission Intent: a JSON object describing the task.

`evidence`:
: OPTIONAL. A non-empty array of evidence entries, each a JSON object
  whose `type` member names its evidence type.

The Mission Intent has these members:

`goal`:
: REQUIRED. A string of at most 4096 characters: the task, for
  presentation to the resource owner. The authorization server never
  interprets it.

`goal_lang`:
: OPTIONAL. A BCP 47 language tag {{RFC5646}} for `goal` and
  `task_bounds`.

`target_resources`:
: REQUIRED. A non-empty array of absolute URIs: the resources the task
  targets, which bound the approved authority ({{ceiling}}).

`task_bounds`:
: OPTIONAL. An array of strings: the client's description of limits on
  the task. It is not an enforced bound.

`purpose`:
: OPTIONAL. A URI naming the task's purpose. A derivation mapping the
  authorization server is configured to trust can use it as a key,
  compared exactly with the configured keys and never inferred from
  the prose members. The entries such a key yields are candidates,
  bounded by the ceiling ({{ceiling}}), narrowed under policy and
  approved like any other. Otherwise it can contribute only to a
  refusal or stricter treatment, and never supplies, widens, or
  relaxes authority.

`expires_at`:
: REQUIRED. An RFC 3339 {{RFC3339}} date-time: the client's ceiling on
  the Mission's lifetime ({{ceiling}}).

Both objects are closed: the authorization server MUST refuse, with
`invalid_request`, a member that neither this document nor a profile it
implements defines. It bounds the sizes of the envelope, the Intent,
and their arrays, and refuses a submission that exceeds them with
`invalid_request`.

This document defines no evidence type. The authorization server MUST
refuse a presented evidence entry whose type it does not support, or
that fails its type's verification, with the
`invalid_mission_intent_evidence` error code ({{iana}}); an
authorization
server that supports no evidence type refuses every presented entry.

## Processing Order {#processing}

After the checks its base makes on the Mission request, the
authorization server processes the Intent in this order, and MUST
refuse a request that fails more than one check with the error of the
earliest failing step:

1. parse the Submission envelope, rejecting input that is not I-JSON
   or that has duplicate member names ({{intent-hash}}), and enforce
   the closed members and the size bounds, and check that each evidence entry is an object with a
   `type` member (`invalid_request`);
2. validate the Intent's members, including a well-formed `goal_lang`
   and an `expires_at` that is well-formed and not past
   (`invalid_request`);
3. apply the Intent ceiling to the requested `authorization_details`
   ({{ceiling}}; `invalid_request`); and
4. verify each presented evidence entry
   (`invalid_mission_intent_evidence`).

The rule of {{I-D.draft-mcguinness-oauth-mission}} that treats a pushed
`resource` or `scope` as a requested subset of the authority the
Intent yields does not apply: the base governs `resource`.

## The Intent Ceiling {#ceiling}

The Intent bounds the authority a Mission can approve:

- **Resources.** Each requested entry, each candidate entry a
  derivation mapping yields, and each entry of the Approved Authority,
  MUST name only resources among the Intent's
  `target_resources`, compared by exact string equality. An entry names
  a resource through each value of its `locations` member
  ({{Section 2.2 of RFC9396}}) and through any member its type defines
  as naming a resource. The authorization server refuses a request
  with a requested entry that names any other resource, or that names
  no resource and so cannot be bounded, with `invalid_request`. It
  omits a candidate entry that fails this way, and treats a request
  whose candidates all fail as one whose mapping yields no candidates.
- **Lifetime.** The Mission's expiry MUST NOT be later than the
  Intent's `expires_at`, in addition to any bound its base sets. An
  approval decision made at or after `expires_at` creates no Mission, and the
  authorization server refuses it with `access_denied`
  ({{Section 4.1.2.1 of RFC6749}}).
- **Audiences.** The authorization server MUST NOT issue a resource
  token for an Intent-bound Mission, at code redemption, refresh, or
  Token Exchange, wherever its base issues a resource token, unless
  each of its audiences is among the recorded `target_resources` or
  is a recipient that an entry of the Approved Authority names. An
  entry names a recipient only through a member its type defines as
  naming the service that receives tokens for the entry's resources,
  and a recipient so named is an audience only for the entries that
  name it. That member is part of the entry, so the resource owner is
  shown it with the authority and it is committed wherever the entry is
  committed. A service root grants no access to sibling targets, and
  an issuer handoff is not a resource audience. The authorization
  server refuses a request that fails this bound with `invalid_target`
  ({{Section 2 of RFC8707}}, {{Section 2.2.2 of RFC8693}}).

The resource and lifetime bounds apply at approval. The audience bound
applies at every issuance, alongside the base's subset rule against the
Approved Authority, and the authorization server checks it at this
point on each path:

- at code redemption, with the audience checks its base makes before
  issuance gating, so a refusal leaves the code usable and the Mission
  unchanged;
- at refresh, after issuance gating, with its base's subset rule, so a
  refresh under an ended Mission is refused by issuance gating first
  and a refusal leaves the Mission unchanged; and
- at Token Exchange, in its base's subset step, the last of the
  ordered exchange checks, before the subset rule's own conditions,
  so an exchange under an ended Mission is refused by issuance gating
  first.

A request that fails both the audience bound and the subset rule is
refused with `invalid_target`.

# Approval {#approval}

The authority remains what the resource owner approves. The base's
requirement to present the authority as it will be granted applies,
and an approval presentation that shows the Intent without that
authority does not conform. In addition, the authorization server:

- presents the Intent's `target_resources` with the authority, so the
  resource owner sees the ceiling the Intent sets ({{ceiling}});
- presents the Intent's `goal`, and its `task_bounds` when present,
  beside the authority, as text the client supplied: rendered as inert
  text, never interpreted as markup, visually distinct from the
  authority, attributed to the client, and never presented as a bound
  that a party enforces;
- SHOULD mitigate Unicode direction-override and confusable-character
  presentation in that text; and
- uses `goal_lang`, when present, to render it.

The Intent's prose bounds authority only through disclosure: the
resource owner can decline authority the words do not support, and the
authorization server can narrow it under policy. The authorization
server does not interpret the prose, and `purpose` acts only as an
exact-match mapping key or toward a refusal or stricter treatment
({{envelope}}).

# The Recorded Intent {#record}

An approval decision for an Intent-bound Mission records these facts
with the Mission. Like the base's other facts, they are fixed when the
Mission is created:

`intent`:
: The approved Mission Intent: the Submission envelope's `intent`
  member, exactly as submitted.

`intent_hash`:
: The intent anchor over `intent` ({{intent-hash}}). A Mission that
  does not record it has the implied value computed over `intent`. A
  recorded value MUST equal the implied value.

`submission_evidence`:
: Present only when the Submission envelope carried evidence: the
  verified evidence facts that the evidence type's specification
  defines.

These facts are members of the Mission Record ({{I-D.draft-mcguinness-oauth-mission-base}}). OAuth 2.0 Mission
Commitments {{I-D.draft-mcguinness-oauth-mission-commitments}} can commit the authority
separately from the task.

The recorded `intent` is the description of the work disclosed at
approval, which the base requires the authorization server to preserve
with the decision ({{I-D.draft-mcguinness-oauth-mission-base}},
Section "What the Decision Fixes"). The authorization server keeps it
unchanged for as long as it keeps the Mission Record: at least until the
Mission ends, and then for a period after the ending that the deployment
documents. A caller it authorizes to read `intent` ({{disclosure}})
verifies the decision by recomputing `intent_hash` over it and comparing
the result with an `intent_hash` it obtained from the authorization
server, such as the client's `mission_intent_hash` ({{confirming}}).

## The Intent Anchor {#intent-hash}

`intent_hash` is the anchor of the commitment construction
({{I-D.draft-mcguinness-oauth-mission-commitments}}, Section "The
Commitment Construction"), with `typ` `mission-intent`,
`iss` the Mission's issuer identifier, and `value` the recorded
`intent`. The authorization server MUST reject a Submission envelope
that is not I-JSON, or that has duplicate member names, rather than
adapt it, so that what it records can be committed. The construction produces the same
bytes as the `intent_hash` of Mission-Bound Authorization for OAuth 2.0
{{I-D.draft-mcguinness-oauth-mission}} for the same Intent and issuer.

# Confirming the Intent {#confirming}

An authorization server that implements only the base can ignore
`mission_intent` as an unrecognized parameter and still create a
Mission, so a Mission's existence does not show that its Intent was
bound. The token response that first issues tokens under an
Intent-bound Mission carries:

`mission_intent_hash`:
: A string: the Mission's `intent_hash`.

The client computes the intent anchor over the Intent it submitted,
with the authorization server's issuer identifier ({{intent-hash}}),
and compares. A client that
submitted an Intent and receives a token response without
`mission_intent_hash`, or with a different value, MUST NOT use the
issued tokens for the work, and SHOULD end the Mission: by revoking
its refresh token {{RFC7009}} under the `refresh` renewal form, and
otherwise at the Mission Record endpoint
({{I-D.draft-mcguinness-oauth-mission-base}}, Section "Lifecycle").

# Disclosure {#disclosure}

No fact this document records is carried in the `mission` claim of a
JWT access token, since every token issued under the Mission carries
that claim and no resource server enforces these facts.

An introspection response {{RFC7662}} for a Mission-bound token MAY
carry `intent_hash` as a member of its `mission` member, and the
Mission Record endpoint's `GET` response MAY carry `intent_hash` and
`intent`, each under the base's rule for disclosing Mission facts
({{I-D.draft-mcguinness-oauth-mission-base}}).

# Authorization Server Metadata {#metadata}

This document defines one authorization server metadata parameter
{{RFC8414}}:

`mission_intent_supported`:
: A boolean. `true` declares that the authorization server implements
  this document. Absent means
  `false`.

A client sends `mission_intent` only to an authorization server that
advertises it, and still confirms each Mission ({{confirming}}).

An authorization server that advertises `mission_intent_supported`
applies its base to each Intent-bound Mission, including the Mission
Record endpoint, which it advertises as `mission_record_endpoint`
whether or not it advertises `mission_supported`
({{I-D.draft-mcguinness-oauth-mission-base}},
Section "Authorization Server Metadata").

# Security Considerations {#security}

**The Intent is not authority.** Before approval the Intent is
untrusted client input, and after approval it is a record of what the
client said the work is. The authority is the requested
`authorization_details`, narrowed and approved. Nothing in the Intent
widens it, and the ceiling ({{ceiling}}) only narrows it.

**Goal and authority can disagree.** The authorization server does
not check that the authority serves the goal; nothing can. A client
can describe one task and request authority for another. The approval
presentation counters this by making the authority the object of
approval and attributing the goal to the client ({{approval}}).

**`purpose` is a client choice.** A `purpose` key selects among
entries a deployment configured, as a `scope` value does, and the
approval fixes what it yields. Exact comparison keeps a confusable URI
from matching a key it does not equal, and inference from the prose
would let the client's words choose authority, so a mapping never
infers a key.

**Downgrade.** An authorization server that ignores `mission_intent`
creates a Mission whose record lacks the Intent. The confirmation
member ({{confirming}}) lets the client detect this before any work.

**Transplant.** The intent anchor binds the authorization server's
issuer identifier, so a committed Intent from one authorization server
does not verify at another.

**No new issuance path.** This document adds requirements to its base
and relaxes none, so the base's security properties for issuance and
enforcement hold.

# Privacy Considerations {#privacy}

The Intent's prose (`goal`, `task_bounds`) persists with the Mission
and can carry personal data about the resource owner or third parties.
The authorization server discloses `intent` only to callers it
authorizes to read it.

The anchors are unsalted: a party that holds a candidate Intent can
confirm it against `intent_hash`, and over guessable content the
anchor discloses the Intent. The authorization server therefore
discloses each anchor only to a caller authorized for it
({{disclosure}}).

# IANA Considerations {#iana}

The Change Controller for the registrations in this section is the IETF.

This document requests registration of:

- `mission_intent` in the "OAuth Parameters" registry, usage location
  authorization request, Reference {{request}};
- `mission_intent_hash` in the "OAuth Parameters" registry, usage
  location token response, Reference {{confirming}}; and
- `mission_intent_supported` in the "OAuth Authorization Server
  Metadata" registry, Reference {{metadata}}.

This document also requests registration of
`invalid_mission_intent_evidence` in the "OAuth Extensions Error"
registry ({{Section 11.4 of RFC6749}}), with usage locations
authorization code grant error response and token error response,
related protocol extension OAuth 2.0 Mission Intent, change controller
IETF, and Reference {{envelope}}.

This document requests registration of `intent`, `intent_hash`, and
`submission_evidence` in the "OAuth Mission Members" registry
({{I-D.draft-mcguinness-oauth-mission-base}}), as Mission Record
members, `intent_hash` also in the introspection `mission` member, and
`intent` and `intent_hash` also in the Mission Record endpoint's
response, Reference {{record}}.

--- back

# The Bounded Work Framework's Requirements {#bounded-work-mapping}
{:numbered="false"}

This appendix is informative. The framework for approved bounded work
{{I-D.draft-liu-mcguinness-oauth-bounded-work}} requires that what was
approved is fixed (R2). The base meets R2 for the approved authority
and the resource owner who approved, and leaves the work as described
to an extension. With this document the record also fixes the work as
described, and `intent_hash` commits it; with OAuth 2.0 Mission
Commitments, `authority_hash` commits the authority separately. The other requirements are met as the base
describes them, subject to the realization's obligations.

# Example {#example}
{:numbered="false"}

The client pushes a Mission request that carries an Intent (line
breaks for display; the two values are shown decoded below):

~~~ http-message
POST /par HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

response_type=code
&client_id=agent-7
&redirect_uri=https%3A%2F%2Fagent.example%2Fcb
&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
&code_challenge_method=S256
&mission_expires_in=86400
&resource=https%3A%2F%2Fpay.example.com
&authorization_details=...
&mission_intent=...
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer
&client_assertion=eyJhbGciOiJFUzI1NiJ9...
~~~

The `authorization_details` value:

~~~ json
[
  {
    "type": "payment_initiation",
    "actions": ["initiate", "status"],
    "locations": ["https://pay.example.com"],
    "instructedAmount": { "currency": "EUR", "amount": "123.50" }
  }
]
~~~

The `mission_intent` value, a Submission envelope:

~~~ json
{
  "intent": {
    "goal": "Pay invoice INV-2207 and confirm the payment.",
    "target_resources": ["https://pay.example.com"],
    "task_bounds": ["One payment only"],
    "expires_at": "2026-12-01T00:00:00Z"
  }
}
~~~

The entry's only location is among `target_resources`, so the request
is within the ceiling. The resource owner approves at
2026-11-30T00:00:00Z, and the token response carries an access token
for the payment service, a refresh token, and the confirmation:

~~~ json
{
  "access_token": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9...",
  "token_type": "DPoP",
  "expires_in": 240,
  "refresh_token": "rt_4mN8qV2xP7sL1tY9zB3k",
  "mission_id": "msn_K9iLTMIDFUiBucaPegc_B4lY",
  "mission_expires_at": "2026-12-01T00:00:00Z",
  "authorization_details": [
    {
      "type": "payment_initiation",
      "actions": ["initiate", "status"],
      "locations": ["https://pay.example.com"],
      "instructedAmount": { "currency": "EUR", "amount": "123.50" }
    }
  ],
  "mission_intent_hash":
    "sha-256:aKKuYS1p_YcBt9C3xdj8KGjf_LwW4w1pGmFiF3vnER4"
}
~~~

The client recomputes `intent_hash` over the Intent it sent, with
issuer `https://as.example.com`, and gets the same value. An auditor
the authorization server authorizes for the intent anchor introspects
the access token and receives, among other members:

~~~ json
{
  "active": true,
  "aud": "https://pay.example.com",
  "mission": {
    "id": "msn_K9iLTMIDFUiBucaPegc_B4lY",
    "issuer": "https://as.example.com",
    "intent_hash":
      "sha-256:aKKuYS1p_YcBt9C3xdj8KGjf_LwW4w1pGmFiF3vnER4"
  }
}
~~~

# Document History {#document-history}
{:numbered="false"}

\[\[ To be removed from the final specification ]]

-00

- Initial version: a Mission Intent layered on a Mission base,
  narrowing only, with the Intent defined here to match
  Mission-Bound Authorization for OAuth 2.0, and an intent anchor
  computed with the commitment construction of OAuth 2.0 Mission
  Commitments.
- The audience bound has a fixed position on each issuance path, and
  a distinct recipient only through an approved entry; Intent is the
  one registration of its parameters and error code.
