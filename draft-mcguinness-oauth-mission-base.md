---
title: "OAuth 2.0 Mission"
abbrev: "OAuth Mission"
category: std

docname: draft-mcguinness-oauth-mission-base-latest
submissiontype: IETF
workgroup: Web Authorization Protocol
number:
date:
consensus: true
v: 3
keyword:
 - oauth
 - mission
 - rar
 - refresh token
 - lifecycle
 - revocation
venue:
  github: "mcguinness/mission-bound-authorization"
  latest: "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-base.html"

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  RFC3339:
  RFC6749:
  RFC6750:
  RFC7009:
  RFC7519:
  RFC7662:
  RFC8259:
  RFC8414:
  RFC8693:
  RFC8707:
  RFC9068:
  RFC9126:
  RFC9396:
  RFC9449:
  RFC9700:
  RFC9728:

informative:
  RFC8705:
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
  I-D.draft-mcguinness-oauth-mission:
    title: "Mission-Bound Authorization for OAuth 2.0"
    target: https://datatracker.ietf.org/doc/draft-mcguinness-oauth-mission/
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-resource-access:
    title: "Mission Resource Access Profile for OAuth 2.0"
    target: https://datatracker.ietf.org/doc/draft-mcguinness-oauth-mission-resource-access/
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026

--- abstract

An OAuth client can obtain several credentials to carry out one
piece of approved work. This specification gives that approval an
identity and a lifecycle independent of any credential. An authorized
party can end just that work without holding its tokens. Issuance
stops when the work ends. Resource servers reject further use within
a stated time.

This specification uses Rich Authorization Requests, existing OAuth
grants and Token Exchange. It defines how another specification can
supply the work description, decision procedure or permission type.

--- middle

# Introduction {#introduction}

OAuth 2.0 Rich Authorization Requests {{RFC9396}} let a client request
structured authority, and a refresh token {{RFC6749}} lets it keep
obtaining access tokens for that authority after the resource owner
approves. Neither identifies the approval as a unit:

- tokens issued from one approval carry no common reference that a
  resource server or an auditor can follow back to it;
- RFC 9396 defines no comparison for deciding whether a later token
  request stays within what was approved ({{Section 6.1 of RFC9396}});
  and
- ending the approval means revoking a refresh token, which only the
  client holds.

This document makes the approval that unit. A Mission is the
authorization server's durable record of one approval of
`authorization_details`. The client requests a Mission by adding the
`mission_expires_in` parameter to an authorization request. After
approval:

- the Mission has an identifier, distinct from the client and from
  every token it issues;
- what was approved is fixed, and more authority requires a new
  Mission;
- every token issued under the Mission names it and conveys no more
  than was approved;
- the authorization server issues nothing under the Mission once it
  has ended; and
- a party holding none of its tokens can end the Mission, and ask
  whether it is active, by its identifier.

The minimum exchange is illustrated in {{overview}}. A client needs
no task language. A resource server needs to understand its own
permission types and the association to the Mission. Neither needs
a particular approval ceremony, signed receipt or family profile.

The framework for approved bounded work
{{I-D.draft-liu-mcguinness-oauth-bounded-work}} describes the problem
independently of a wire protocol. {{bounded-work-mapping}} states
which properties this protocol supplies and which a specification
that extends Missions, or the deployment, must complete.
{{extension-points}} gives the contract for doing so.
Mission-Bound Authorization for OAuth 2.0
{{I-D.draft-mcguinness-oauth-mission}} is one such composition.

## Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

This document uses the terms authorization server, client, resource
server, resource owner, access token, refresh token, and authorization
code from {{RFC6749}}, and authorization details from {{RFC9396}}.

Mission:
: An authorization server's durable record of one approval of
  authorization details, with a lifecycle ({{lifecycle}}).

Mission Identifier:
: The string that identifies a Mission at the authorization server
  that holds it ({{record}}).

Approval decision:
: The authorization server's decision on a Mission request: to create
  the Mission, or to refuse ({{approval}}).

Mission request:
: A request that asks the authorization server to create a Mission:
  an authorization request that carries `mission_expires_in`
  ({{requesting}}), or the request a creation path defines
  ({{creation-paths}}).

Approved Authority:
: The `authorization_details` array the approval established for a
  Mission.

Mission grant lineage:
: The refresh tokens or renewal authorization through which the
  Mission's client obtains further tokens under a Mission ({{lineage}}).

Mission-bound token:
: An access token or refresh token issued under a Mission.

Mission-governed operation:
: An operation that a resource server performs only for a
  Mission-bound access token ({{rs-enforcement}}).

# Protocol Overview {#overview}

~~~ ascii-art
Client                 Authorization Server       Resource Server
  |                             |                         |
  |-(1) authorization request ->|                         |
  |     authorization_details,  |                         |
  |     mission_expires_in      |                         |
  |                             |-(2) approval;           |
  |                             |    Mission created      |
  |<-(3) authorization code ----|                         |
  |-(4) token request --------->|                         |
  |<-(5) tokens, mission_id, ---|                         |
  |      mission_expires_at     |                         |
  |-(6) request with access token (mission claim) ------->|
  |                             |  (7) Mission active,    |
  |                             |      and within the     |
  |                             |      approved authority?|
  |-(8) refresh --------------->|                         |
  |    (issued only while the   |                         |
  |     Mission is active)      |                         |
~~~
{: title="A Mission from approval to use"}

1. The client sends an authorization request with
   `authorization_details` and `mission_expires_in` ({{requesting}}).
2. The resource owner approves; the authorization server creates the
   Mission ({{approval}}).
3. and 4. The client redeems the authorization code.
5. The token response carries the Mission Identifier and expiry
   ({{token-response}}).
6. and 7. The resource server checks the token, the Mission's state,
   and the operation against the carried authority ({{rs-enforcement}}).
8. Refresh, and any other issuance under the Mission, succeeds only
   while the Mission is active ({{gating}}).

At any time, an authorized party can end the Mission or read its state
at the Mission Record endpoint ({{management}}).

# Requesting a Mission {#requesting}

This document defines the following authorization request parameter:

`mission_expires_in`:
: A positive integer: the requested maximum lifetime of the Mission,
  in seconds from approval. Its presence requests a Mission.

An authorization request that carries `mission_expires_in` MUST also
carry `authorization_details` {{RFC9396}}, unless the authorization
server implements a derivation specification that accepts a request
without them ({{derivation}}). The authorization server MUST refuse,
with the `invalid_request` error code, an authorization request that
carries `mission_expires_in` with a value that is not a positive
integer, or without `authorization_details` when it implements no
derivation specification. A derivation specification states the
refusal when its mapping yields no candidates. A client SHOULD send
the request as a Pushed Authorization Request {{RFC9126}}. The request
can also carry `scope`, as {{Section 3.1 of RFC9396}} allows, but a
Mission-bound access token conveys no authority through it
({{subset}}).

A client using only this document learns whether the authorization
server accepts its request from `mission_supported` ({{metadata}})
before it sends the request, and whether it got a Mission from
`mission_id` in the token response after it.
An authorization server that does not implement this document can
ignore `mission_expires_in` as an unrecognized parameter
({{Section 3.1 of RFC6749}}), or refuse a pushed request that carries
it. A client that requested a Mission and receives a token response
without `mission_id` MUST NOT use the issued tokens for the work it
requested the Mission for, and SHOULD revoke them {{RFC7009}}.

# Approval and Creation {#approval}

The authorization server establishes the Approved Authority from the
requested `authorization_details`, or, where a derivation
specification supplies them, from candidate entries ({{derivation}}).
It MAY narrow them under its policy, and the resource owner MAY narrow
them further. Each entry of the Approved Authority MUST be of the same
type as a requested or candidate entry and MUST grant no more than
that entry; an entry is never widened and
entries are never combined. Before approval, the authorization server
presents the authority it will approve, as it will be granted, in
terms the resource owner can understand.

The authorization server discloses the maximum lifetime with the
authority and verifies that the authenticated resource owner may approve
each entry for this client. It MUST refuse creation if the decision does
not cover the authority and deadline it would record. An input supplied
by the client, even a signed description, cannot establish that decision
on its own. A specification can define approval by another party, such
as an administrator approving for the resource owner, together with the
record member that names that party. It can also define approval with no
person at the decision, such as by an organizational policy; such a
specification states what replaces the presentation and the
authentication above, and records what decided: the authenticated party,
or a named policy ({{extension-points}}). An approval decision creates
the Mission and the grant it delivers together: on the path this
document defines, the authorization code, whose redemption starts the
Mission's lineage ({{lineage}}) and which the authorization server
issues only when the Mission is recorded. A declined or abandoned
request creates neither. A retried or duplicate delivery of one approval
decision within the approval interaction's lifetime MUST receive the
outcome of the first, the same response or the same refusal. The
authorization server applies the authentication and authorization
requirements of the approval mechanism before returning a recorded
outcome. A retried or duplicate delivery MUST NOT create a second
Mission or yield a second grant.

## What the Decision Fixes {#decision}

A later policy decision can reduce usable authority. It cannot alter
what was approved. The server MUST bind the decision to the approved
entries, the applicable end conditions and the decision maker at
creation. For self-approval, `sub` identifies the decision maker.
A specification separating these roles defines the association
between the subject and the accountable approver.

Where the authorization server discloses a description of the work
or a completion criterion at approval, it MUST preserve the disclosed
version with the decision. A protected, immutable reference suffices
if an authorized reader can resolve it for the stated retention
period. A mutable template or an unverifiable digest cannot serve
this purpose. The specification that defines the description
specifies that period, or how a deployment states it, who can verify
the decision and how. These
facts do not belong in a resource credential. Successful
verification of historical approval MUST NOT replace a check of
current state or entitlement, or reopen a terminated Mission.

## Other Creation Paths {#creation-paths}

A specification can define another path that creates a Mission, such
as a backchannel or device authorization flow, a deferred approval, or
the activation of a standing approval. Such a path:

- creates the Mission atomically with the grant or token response it
  delivers, and starts the Mission's lineage at its first token
  response to the Mission's client ({{lineage}}), which can follow
  creation when the Mission's client is not the party that requested
  it; it issues no refresh token under the Mission before then. Where
  the requesting client already holds a code for a pending request,
  approval binds that code to the grant. Before approval the code
  conveys no authority;
- carries the client's requested lifetime, as `mission_expires_in` or
  an equivalent the path defines, and the requested authority, as
  `authorization_details`, by reference to a standing approval that
  states it, or by derivation ({{derivation}}) where the path
  explicitly permits that omission;
- establishes the Approved Authority as {{approval}} requires, under
  the approval model it or another specification defines; and
- issues tokens under the Mission only as this document does, with the
  token response members ({{token-response}}), the subset rule
  ({{subset}}), and issuance gating ({{gating}}).

A standing approval that authorizes later activations is not itself a
Mission: each activation is its own approval decision under this
document and creates one Mission, which the specification defining the
standing approval relates to it.

A Mission that a path creates from another Mission, such as a
successor that replaces it or a child, or that a template dispatches,
has its own lineage. The path decides its renewal form
({{lineage}}), and any ending authorization ({{lifecycle}}), for that
Mission's client. A successor is `refresh` only where the
authorization server decides to issue that client refresh tokens
({{Section 4.14.2 of RFC9700}}) and, after a predecessor that was not
`refresh`, only under an authorization the path establishes
independently for that form. It is `grant` only under a renewal
authorization recorded for it, and `none` only where its client can
end it. No Mission receives another's renewal authorization.

## Derived Authority {#derivation}

A derivation specification can supply candidate entries before
approval. It defines the authenticated inputs and trusted mapping
that produces them. No input grants
authority by itself: a task description, a signature over one, or a
stated purpose yields entries only through such a mapping. The
authorization server applies its policy to the candidates, presents
the resulting entries as {{approval}} requires, and fixes the Approved
Authority at the approval decision. Where the request also carries
`authorization_details`, they remain the ceiling: each candidate is of
the same type as a requested entry and grants no more than it. An
authorization server that implements no derivation specification
refuses a Mission request without `authorization_details`
({{requesting}}).

# The Mission Record {#record}

A Mission Record is a JSON object {{RFC8259}} with these members:

`id`:
: REQUIRED. A string: the Mission Identifier.

`issuer`:
: REQUIRED. A string: the authorization server's issuer identifier
  {{RFC8414}}.

`client_id`:
: REQUIRED. A string: the client the Mission was approved for.

`sub`:
: REQUIRED. A string: the resource owner the Mission is for, as the
  authorization server identifies them. The resource owner approves
  the Mission unless a specification defines approval by another party
  ({{extension-points}}).

`created_at`:
: REQUIRED. A string: an RFC 3339 {{RFC3339}} date-time, the instant
  of the approval decision that created the Mission.

`expires_at`:
: REQUIRED. A string: an RFC 3339 date-time set by the authorization
  server. It MUST be later than `created_at` and MUST NOT be later
  than `created_at` plus the requested lifetime (`mission_expires_in`,
  or the equivalent a creation path defines).

`authority_set`:
: REQUIRED. An array: the Approved Authority, as the approved
  `authorization_details` entries.

`state`:
: REQUIRED. A string: the Mission's lifecycle state, `active` or
  `terminated`, or a state a specification registers ({{lifecycle}}).

`termination`:
: Present exactly when `state` is `terminated`. An object:

  `reason`:
  : REQUIRED. A string: why the Mission ended, a value of the Mission
    Termination Reasons registry ({{iana-reasons}}): `revoked`
    or `expired` in this document, or a reason a specification
    registers.

  `terminated_at`:
  : REQUIRED. A string: the RFC 3339 instant the termination took
    effect; for `expired`, the Mission's `expires_at`.

  A specification that registers a termination reason can define
  further members of `termination` for it.

`state` changes only as {{lifecycle}} allows. The authorization
server writes `termination` once, together with the transition to
`terminated`, and MUST NOT change it: a later event does not replace
the reason of a Mission already terminated. A member another
specification defines to record an ending is written with
`termination`, and one it defines for a state it registers is written
on entering that state and holds only while the Mission is in it
({{extension-points}}). Every other member, including members another
specification defines, is fixed when the Mission is created and never
changes.
More authority than the Approved Authority requires a new Mission
through a new approval; the existing Mission continues under its own
Approved Authority until it ends.

A Mission Identifier is an opaque string of the characters
`[A-Za-z0-9_-]`, carries at least 128 bits of entropy, and is unique at
its authorization server. The pair (`issuer`, `id`) identifies a
Mission globally. The record is a logical object: this document
requires no storage form, and its JSON form governs wherever the
record, or a part of it, is exchanged.

# Mission-Bound Tokens {#tokens}

## Token Response {#token-response}

The token response that starts the Mission's grant lineage
({{lineage}}) MUST carry a refresh token when the Mission's renewal
form is `refresh`. Under another form, the authorization server MUST
NOT issue a refresh token under the Mission. Besides the tokens and the
granted `authorization_details` ({{Section 7 of RFC9396}}), the response
that starts the lineage MUST carry:

`mission_id`:
: A string: the Mission Identifier. It is a reference only; presenting
  it authorizes nothing.

`mission_expires_at`:
: The exact RFC 3339 string of the Mission's `expires_at`. The
  `expires_in` parameter describes the access token's lifetime, not
  the Mission's.

Any other token response under a Mission SHOULD carry `mission_id`
and `mission_expires_at`. Before it uses a token response for the
work, a client confirms each extension it requires, as
{{extension-points}} describes.

A public client's refresh token MUST be sender-constrained or rotated
on each use ({{Section 2.2.2 of RFC9700}}), since it carries the
Mission's authority for the Mission's whole lifetime.

## Mission Grant Lineage {#lineage}

A Mission's grant lineage starts at the first token response under
the Mission to its client: the redemption of its authorization code
({{approval}}), or the response a creation path defines
({{creation-paths}}). It renews in the Mission's renewal form, which
the authorization server fixes when it creates the Mission and never
changes. The form is not a member of the Mission Record:

- `refresh`: by refresh tokens, the first in that response
  ({{token-response}}).
- `grant`: by a renewal grant that another specification defines,
  which authenticates its presenter independently of every earlier
  credential. The authorization server records which party may renew
  the Mission by that grant. That renewal authorization belongs to
  that Mission only, even where the grant can serve other contexts.
  The grant identifies the Mission as its specification defines, and
  that identification authorizes nothing.
- `none`: no renewal. After the first response, every token issued
  under the Mission derives from one of its tokens and expires no
  later than that token ({{exchange}}, {{another-client}}), and no
  direct grant is issued from the Mission's record
  ({{other-issuers}}). Further work needs a new Mission.

On the authorization code path the form is `refresh`, `none` where the
authorization server decides not to issue refresh tokens to the client
({{Section 4.14.2 of RFC9700}}), or `grant` where a renewal grant's
specification applies to the client. A creation path, or the
specification of a renewal grant, that admits both `grant` and `none`
says how the client tells them apart. A Mission has a form other than
`refresh` only where its client can end it without a refresh token
({{lifecycle}}); where no form is available, it creates no Mission.

Every refresh token the authorization server issues under the Mission
belongs to its lineage and to no other Mission. A lineage can hold
several refresh tokens, each rotating on its own; issuing one revokes
none, and the refresh check refuses a token that rotation replaced
({{gating}}). Each Mission has its own lineage: creating a Mission
replaces no refresh token or renewal authorization the client already
holds, for this or any other Mission or grant.
The authorization server refuses a refresh token that resolves to a
Mission but does not belong to its grant lineage with `invalid_grant`
and neither `mission_error` nor `mission_refusal` ({{gating}}).

## The mission Claim {#mission-claim}

The `mission` claim is a JSON object:

`id`:
: REQUIRED. A string: the Mission Identifier.

`issuer`:
: REQUIRED. A string: the Mission's `issuer`.

A JWT access token {{RFC9068}} issued under a Mission MUST carry the
`mission` claim and the `authorization_details` it grants. Its `exp`
MUST NOT be later than the Mission's `expires_at`, and its lifetime
(`exp` minus `iat`) MUST NOT exceed the acceptance window
({{window}}), since the authorization server cannot know whether a
resource server validates the token locally. An introspection
response {{RFC7662}} for an opaque Mission-bound access
token carries the same `mission` member and `authorization_details`,
and an `exp` member no later than the Mission's `expires_at`, when the
token is active. A Mission-bound token is active only while
its Mission is active.

The `mission` claim and the introspection `mission` member are open
objects: a consumer ignores a member it does not understand, and no
member grants or widens authority.

## The Subset Rule {#subset}

Every access token the authorization server issues under a Mission,
and every credential that carries a Mission to another issuer
({{other-issuers}}), has an audience. Such a credential is a carrying
token, which Token Exchange issues, or a direct grant, which the
Mission's issuer issues from its record. For an access token, the
audience is
the resource the request names with `resource` ({{RFC8707}}), with
`resource` or `audience` at Token Exchange ({{RFC8693}}), or one the
authorization server assigns when the request names none. For a
credential addressed to another issuer, it is that issuer. Each
entry of `authorization_details` MUST meet three conditions:

1. **Within the bound.** It is an entry of the bound carried
   unchanged, or a narrowing of one such entry under a comparison that
   the entry's type defines, and it never combines rights from several
   entries. At the first issuance, at refresh and at a renewal grant,
   the bound is the
   Approved Authority: a refresh can ask for any authority the
   Mission's grant lineage holds, as a refresh under
   {{Section 6 of RFC6749}} can ask for any scope originally granted.
   At any redemption of a grant for another client, the additional
   bounds of {{another-client}} apply.
   At Token Exchange, the bound is the subject token's
   `authorization_details`, so an exchange never restores authority
   the subject token does not carry, and a chain of exchanges only
   narrows. For a direct grant, the bound is the Approved Authority,
   as further limited by the specification that defines the grant.
   At a receiving issuer, the bound at redemption and each later
   issuance is the redeemed credential's `authorization_details`
   ({{other-issuers}}).
2. **Within the request.** Where the request carries
   `authorization_details`, the entry is a requested entry or a
   narrowing of one; an entry broader than the requested one is never
   issued in its place.
3. **For the audience.** The entry applies to every audience of the
   credential: its `locations` ({{Section 2.2 of RFC9396}}) include the
   audience value, compared as strings, or its type defines how it
   applies to that audience. Only for a carrying token or direct
   grant can the issuer relationship define how an entry applies
   to the receiving issuer ({{other-issuers}}). An entry with none
   of these applies nowhere. For a grant issued under
   {{another-client}}, the authorization server determines the
   applicability of each entry using its approved resource audiences,
   not the grant's own audience; the recipient of the grant does not
   replace or expand those audiences.

Where the request carries no `authorization_details`, the
authorization server issues the entries of the bound that apply to the
audience, unchanged. The authorization server MUST refuse a request
that carries `authorization_details` with the
`invalid_authorization_details` error code ({{Section 6 of RFC9396}})
when a requested entry fails a condition, or needs a comparison that
the entry's type does not define or that cannot decide it; and MUST
refuse a request that carries none with `invalid_target`
({{Section 2 of RFC8707}}) when no entry of the bound applies to the
audience. The Mission Resource Access Profile
{{I-D.draft-mcguinness-oauth-mission-resource-access}} is an example of
a type specification that defines a comparison. This document defines
no way to discover which narrowings an authorization server accepts; a
client that needs one learns from the refusal.

A Mission-bound access token carries no `scope`, in the token or in an
introspection response, unless a specification that bounds `scope` by
the Approved Authority applies ({{extension-points}}). A `scope` value
requested with a Mission, such as `openid`, keeps its own meaning
outside the Mission and conveys no authority through a Mission-bound
token.

## Token Exchange {#exchange}

This section governs a Token Exchange request whose subject token
carries a `mission` claim, or is Mission-bound by the authorization
server's own record. Such an exchange preserves the Mission. Any
other exchange is outside this section; {{governed}} still applies
to it. A request for a new approval
carried in the same grant type is a separate creation path. Its
specification defines how a request selects it, proof of the source,
idempotency and authority for the new decision. The authorization
server MUST refuse with `invalid_request`, before it consumes or
issues anything, a request that selects more than one operation it
recognizes, or one operation it recognizes but does not support. An
audience alone never selects delegation or a new approval.

A client exchanges a Mission-bound access token, or a token of a type
defined under {{exchange-types}}, using a Token Exchange request
({{Section 2.1 of RFC8693}}). The `subject_token_type` MUST identify
the type of the presented credential,
`urn:ietf:params:oauth:token-type:access_token` for an access token.
Only the Mission's client exchanges, unless a specification defines
delegation ({{delegation-exchange}}) or a grant for another client
({{another-client}}), and only a subject token it shows it holds:

- a refresh token is never a subject token;
- for a sender-constrained subject token, the request's proof of
  possession MUST use the key the subject token is bound to; for DPoP,
  the request's DPoP proof is signed with that key, which {{RFC9449}}
  alone does not require; and
- for a subject token that is not sender-constrained, the client MUST
  authenticate as a confidential client, so a public client exchanges
  only sender-constrained subject tokens.

The issued token is an access token (the response's
`issued_token_type` is `urn:ietf:params:oauth:token-type:access_token`),
unless a specification defines another token type ({{exchange-types}}).
It carries the same `mission` claim, meets the subset rule
({{subset}}), has an expiry no later than the subject token's, and is
gated on the same Mission ({{gating}}). A token issued for the
requesting client's own use is bound to the key of the request's proof
of possession where there is one; a grant for another client is bound
to that client instead ({{another-client}}). The authorization server
MUST refuse, with `invalid_request`, an exchange whose
`subject_token_type` or `requested_token_type` names a token type that
is neither an access token nor one it supports under {{exchange-types}},
and MUST NOT include a
`refresh_token` in its response, although {{Section 2.2.1 of RFC8693}}
permits one: the Mission's grant lineage ({{lineage}}) is its only
refresh path.

The authorization server first applies its token endpoint's own checks,
with their own error codes: client authentication (`invalid_client`,
{{Section 5.2 of RFC6749}}) and, where DPoP is used, the proof's
validity (`invalid_dpop_proof`, {{Section 5 of RFC9449}}), including any
nonce it requires (`use_dpop_nonce` with a `DPoP-Nonce` header,
{{Section 8 of RFC9449}}). It then MUST check the exchange in this
order, and MUST refuse it at the first failure with `invalid_request`
({{Section 2.2.2 of RFC8693}}) unless a step names another code:

1. that the subject token is a Mission-bound access token, or a token
   of a type a specification defines ({{exchange-types}}), that the
   authorization server issued, by its signature or its own record;
   that it is of the type its `subject_token_type` names; and that
   this exchange accepts that type as its subject token;
2. that the client is that Mission's client: by its authentication,
   or, for a public client, by the `client_id` it presents together
   with the proof of the subject token's key, which only the Mission's
   client received;
3. that the client holds the subject token, as above;
4. issuance gating ({{gating}}), which refuses with `mission_error`
   when the Mission has ended, including when it has expired, and with
   `mission_refusal` when it has not;
5. that the subject token itself is still valid: not revoked on its
   own, not expired, and meeting any other condition the authorization
   server applies to it; and
6. the subset rule ({{subset}}), with its own error codes.

Only an exchange that passes the token endpoint's checks and steps 1 to
3 can receive `mission_error` or `mission_refusal`, so a party that
cannot show it holds the subject token learns nothing about the Mission.
Step 4 precedes step 5, so a Mission that has ended takes precedence
over the token's own expiry or revocation, including when the token
expires with its Mission. A token revoked on its own under an active
Mission is refused at step 5, with `invalid_request` and no
`mission_error`.

### Other Token Types {#exchange-types}

A specification can define a token type for the subject token or the
issued token of an exchange under a Mission. It MUST define the
token's purpose, who presents it and to whom, the proof its presenter
gives, its authority, lifetime and replay handling, and how it follows
the Mission's lifecycle. Every rule of {{exchange}} applies to such an
exchange, except where {{delegation-exchange}}, {{another-client}} or
{{other-issuers}} lets the specification replace it, and so do the
limits of {{extension-points}}.

### Delegation {#delegation-exchange}

A specification that defines delegation can admit a party other than
the Mission's client to exchange, such as a delegate that presents an
`actor_token` ({{Section 2.1 of RFC8693}}). It replaces the holder
rules above and steps 2 and 3 with how each party it admits shows that
it holds what it presents, and states how the issued token identifies
the party, such as in the `act` claim. Every other rule of this
section applies, and so do the limits of {{extension-points}}.

### Grants for Another Client {#another-client}

A specification can define an exchange that issues a grant for a
client other than the requesting client to redeem. At issuance of the
grant, the specification defines how the authorization server
establishes that the requesting client is entitled to obtain the
grant; this check replaces step 2 of {{exchange}}. The requesting
client MUST demonstrate possession of the subject token as that
section requires. The grant names exactly one client that can redeem
it and MUST NOT authorize access to a protected resource. It is bound
to that client, not to the key of the request's proof of possession.

At redemption, the authorization server MUST authenticate the
redeeming client by a method it relies on to identify the client
({{Section 2.3 of RFC6749}}), verify that it is the client the grant
names, and verify the client's proof of possession. It MUST bind each
access token it issues to the key of that proof. A redemption by
Token Exchange replaces the holder rules and steps 2 and 3 of
{{exchange}} with these checks. The specification defines the grant's
token type ({{exchange-types}}), its lifetime and replay handling, and
how the client redeems it. Issuance gating ({{gating}}) applies at
both requests, and so do the limits of {{extension-points}}.

At each redemption, including the first, each entry of
`authorization_details` in an access token the authorization
server issues MUST satisfy {{subset}} against both the authority
the grant conveys and the authority currently available under
the Mission for that audience. A refresh under the Mission's grant
lineage remains subject to the bound for refresh in {{subset}}.

The grant MUST be valid when redeemed. At redemption by Token
Exchange, the issued token expires no later than the subject token
({{exchange}}). At redemption by another grant type at the Mission's
issuer, the grant's expiry bounds when it can be redeemed.
Credentials issued at redemption follow the Mission's lifetime
limits, under the `none` form expire no later than the grant
({{lineage}}), and follow any stricter limits the defining
specification imposes.

At a JWT bearer grant redemption, after the checks that establish
the grant's validity and its presenter's entitlement, a refusal
because the Mission has ended returns `invalid_grant` with
`mission_error`. A refusal because of the Mission while it continues
returns `mission_refused` with `mission_refusal` and MUST leave an
otherwise usable grant unconsumed with its original expiry. A
redemption by Token Exchange follows {{gating}}.

In response to an authorized introspection request from a resource
server for a grant for another client, the authorization server MUST
return only `{"active":false}`.

### Other Issuers {#other-issuers}

A specification can let a receiving issuer issue access tokens for a
Mission from a credential the Mission's issuer provides: a carrying
token, which Token Exchange issues from a presented Mission-bound
access token under a token type of its own ({{exchange-types}}), or a
direct grant issued from the Mission's record. That specification
defines the issuers' trust, the entries that apply at the receiving
issuer ({{subset}}), and how the credential is verified, redeemed
once, and renewed. Whatever it defines:

- the receiving issuer acts only under a trust relationship
  established with the Mission's issuer before any credential is
  presented;
- it accepts a credential only from its proven holder; every token it
  issues is sender-constrained, identifies the Mission and stays
  within the authority and expiry of the credential it redeemed, and
  each later issuance requires a fresh proof by the holder;
- at redemption and at each later issuance, it MUST establish that the
  Mission is active, and MUST order its final decision to release each
  result with the revocation commit of the Mission's issuer
  ({{gating}}), so that ending the Mission stops issuance at every
  issuer. If it cannot establish the state or that order, it MUST
  issue nothing; and
- it MUST NOT issue a refresh token or start any other renewal
  lineage: renewal requires a new credential from the Mission's
  issuer.

The limits of {{extension-points}} bind every receiving issuer.

## Issuance Gating {#gating}

The authorization server MUST NOT issue a token under a Mission, at any
issuance path, unless the Mission is `active` at the instant of
issuance. For an ended Mission the authorization server refuses a first
issuance or refresh with `invalid_grant` ({{Section 5.2 of RFC6749}}). A
creation path that uses a different error for a terminal polling outcome
specifies that error ({{creation-paths}}). A Token Exchange whose
subject token's Mission is inactive receives `invalid_request`
({{Section 2.2.2 of RFC8693}}). When the Mission is `terminated`, the
authorization server MUST add this member to the error response:

`mission_error`:
: A string: the Mission's termination reason ({{record}}).

The authorization server MUST NOT add `mission_error` for a Mission
that is not terminated. A client that receives `mission_error`
from the authorization server, even with an unknown value, stops
the work and does not seek another credential for it. The Mission
has ended and no retry under it succeeds. A resource
server's challenge alone is advisory ({{challenge}}).

The authorization server MUST refuse an issuance that it releases
after it has acknowledged a revocation of the Mission, as it refuses
one under an ended Mission. It releases a result when it makes its
final decision to return it, not when delivery of the response
completes, so a result prepared before the acknowledgment and released
after it is refused. It acknowledges a revocation when it commits the
Mission's termination with reason `revoked`; receiving or queuing a
revocation request does not acknowledge it, and acknowledgment does
not wait for a response to complete. This check at release concerns
an acknowledged revocation; the gate above governs the Mission's state
at issuance.

When the authorization server refuses an issuance under a Mission that
has not ended because of the Mission rather than the request, either
because the Mission is in a state another specification registers or
because of a condition of the Mission as a whole that another
specification defines, such as an exhausted budget, it refuses at
refresh with the error code `mission_refused` and at Token Exchange
with `invalid_request` ({{Section 2.2.2 of RFC8693}}). A specification
that defines an issuer relationship ({{other-issuers}}) can name
another error code for such a refusal at its own exchange. Except for a
first issuance through an authorization code, the authorization
server MUST add this member in place of `mission_error`:

`mission_refusal`:
: A string: why the issuance is refused while the Mission continues:
  for a refusal because of the Mission's state, the name of that state
  ({{iana-states}}); otherwise a value of the OAuth Mission Refusal
  Reasons registry ({{iana-refusals}}).

A refusal because of what the request asks for, such as an audience
or authority outside a bound, carries the error code its rule names and
neither member. A specification that defines a condition states
whether a refusal under it is because of the Mission or the request.

`mission_refused` is a token error response code
({{Section 5.2 of RFC6749}}). The Mission continues and the
presented grant remains usable. A refusal with this code MUST NOT
consume, rotate or revoke the grant. At refresh the authorization
server MUST decide whether to issue and whether to rotate the
refresh token atomically with respect to the Mission's entry into a
state another specification registers. If that entry takes effect
first, the authorization server MUST refuse the refresh without
consuming, rotating or revoking its otherwise usable token. If the
refresh succeeds first, the entry preserves the refresh token that
refresh issued. Neither case extends a token's lifetime.

A client that receives `mission_refusal` keeps its grant and
retries only as both the grant and the refusal reason permit.
For an unknown reason it stops automatic retries. An exhausted
limit can stop further issuance while access tokens already
issued remain usable.

The first issuance through an authorization code is the exception. An
authorization code is used once ({{Section 4.1.2 of RFC6749}}), so
when this gate would refuse a validated code, the authorization server
consumes the code and, atomically with consuming it, records the
Mission `terminated` with reason `revoked`, unless the Mission has
already ended, in which case it keeps the reason already recorded; it
then refuses with `invalid_grant` and a `mission_error` carrying that
reason. Ending the Mission is this document's choice: a Mission whose
code is spent has no grant through which its client could use or end
it.

For a first issuance on a grant the client can present again, a
non-ending refusal MUST leave the grant unconsumed with its
original expiry. The creation path specifies the error code,
which can be `mission_refused`, and how the client can resume.
It MUST preserve the underlying protocol's polling, expiry and
replay rules. Before approval the pending request has no Mission
and receives neither Mission signal. After approval, repeated
presentations MUST yield at most one successful first issuance.

Before this gate, the authorization server applies the checks whose
failures keep their own errors and leave the Mission unchanged. At the
first issuance through an authorization code, it authenticates the
client, validates the code, including any code verifier, proof of
possession, and DPoP nonce ({{Section 8 of RFC9449}}) it requires, and
checks the audiences the request names ({{subset}}, {{governed}}). A
`use_dpop_nonce` challenge MUST leave an otherwise usable Mission
authorization code available for retry with the supplied nonce. Any
other refusal before the Mission issuance gate MUST preserve an
otherwise usable Mission authorization code and MUST leave the Mission
unchanged. The exception is replay: where the authorization server
revokes the lineage on detecting replay of an authorization code
({{Section 4.1.2 of RFC6749}}) or presentation of a replaced refresh
token, the Mission ends with reason `revoked` ({{lifecycle}}), and the
replaying request is refused with `invalid_grant` and neither
`mission_error` nor `mission_refusal`. A Mission that has already
ended keeps its reason. At the first issuance on
another creation path, it validates the grant as that path requires.
At refresh, it authenticates the client, confirms that the
refresh token belongs to the Mission's grant lineage ({{lineage}})
and was issued to that client,
including any sender constraint the token carries,
and, where refresh tokens rotate, that the token has not been
replaced, treating the presentation of a replaced one as reuse. It
then refuses with `mission_error` a refresh under a Mission that has
ended; then checks the token's own expiry and revocation, refusing a
token that fails them with `invalid_grant`; and only then refuses with
`mission_refused` a refresh under a Mission that has not ended. So a
refresh token whose Mission has ended is refused with `mission_error`
when it has not been replaced and the authorization server still
recognizes it, including one it revoked when the Mission ended; a
replaced one is refused as replay, with neither member. At refresh,
`mission_refused` is returned only for
a token that remains usable. At a renewal grant ({{lineage}}), it
first validates the grant as its specification requires, including
its issuer, integrity, audience, expiry, any holder binding, and that
it was not used before, and confirms that the Mission's renewal
authorization covers the
party the grant authenticates. It refuses a grant that fails these
checks, or that identifies a Mission whose renewal authorization does
not cover that party, with `invalid_grant` and neither `mission_error`
nor `mission_refusal`. It then refuses with `mission_error` a renewal
under a Mission that has ended, and only then with `mission_refused`.
At Token Exchange it follows the order of {{exchange}}. It returns
`mission_error`, `mission_refused`, or
`mission_refusal` only to a request that passes the checks preceding
this gate.

## Mission-Governed Resources {#governed}

A resource is Mission-governed when the deployment classifies it so, or
when protected resource metadata the authorization server has
authenticated declares `mission_required` as `true`
({{rs-enforcement}}); metadata that omits the member does not clear a
deployment's classification. The authorization server MUST NOT issue a
token for a Mission-governed resource outside a Mission, on any grant
type. It checks every audience the token would carry, including one it
assigns by default, and refuses the whole request with `invalid_target`
({{Section 2 of RFC8707}}) when any of them is Mission-governed and the
issuance is not under a Mission, before it consumes or rotates a refresh
token. An issuance is under a Mission when it starts or derives from the
Mission's grant lineage, is a creation path's issuance for the Mission
({{creation-paths}}), derives from an exchange of a Mission-bound
token, or derives from a token or grant an issuer relationship names
({{other-issuers}}). A token for the Mission Record endpoint
({{management}}) is not a token for a Mission-governed resource.
Authentication, syntax, and grant-validation failures keep their own
errors and precedence.

# Lifecycle {#lifecycle}

A Mission is `active` from approval and `terminated`, with a reason,
once it ends ({{record}}); other specifications can register states
between the two:

- `active`: the only state in which the authorization server issues
  tokens under it and a resource server relies on it.
- `terminated`: a terminal state. Its `termination.reason` says why
  the Mission ended: `revoked` when an authorized party ended it, its
  grant lineage was revoked, or this gate refused its first issuance
  through a validated authorization code ({{gating}}), or `expired`
  when its `expires_at` passed.

| From | Event | To | Reason |
|---|---|---|---|
| (none) | approval | `active` | |
| not `terminated` | revocation | `terminated` | `revoked` |
| not `terminated` | `expires_at` reached | `terminated` | `expired` |
{: title="Mission lifecycle"}

Revocation and expiry end a Mission from any state other than
`terminated`, including a state another specification registers.

A Mission is revoked when an authorized party ends it at the Mission
Record endpoint ({{management}}), when issuance gating refuses its first
issuance through a validated authorization code ({{gating}}), or when
its grant lineage is revoked: the client revoking a refresh token of the
lineage {{RFC7009}}, or the authorization server revoking the lineage,
for example on detecting replay of an authorization code or of a
replaced refresh token ({{gating}}). So a client ends its own
`refresh` Mission by revoking any refresh token of its lineage, and the
authorization server MUST accept a lineage's refresh token for
revocation at a {{RFC7009}} endpoint it advertises as
`revocation_endpoint` ({{RFC8414}}). The
Mission Record endpoint also serves an authorized party acting on a
Mission by its identifier. Rotation, which replaces a
refresh token with another of the same lineage, is not revocation.
Revoking an access token alone does not end the Mission; where the
authorization server also revokes the refresh token, as
{{Section 2.1 of RFC7009}} permits, the lineage is revoked and the
Mission ends.

A Mission whose renewal form is not `refresh` ({{lineage}}) gives its
client no refresh token to revoke. When the authorization server
creates such a Mission, it MUST record the Mission's ending
authorization: that the Mission's client may end that Mission at the
Mission Record endpoint ({{management}}). It MUST NOT give a Mission
that form unless the client can already exercise that authorization
there by a mechanism authorized for it; creating the Mission
authorizes no mechanism. Unless an explicit policy of the
authorization server establishes that the client alone holds its
credentials and may end the Missions of every resource owner it
serves, the ending authorization holds only for an access token
issued to the client for the Mission's resource owner, so that one
user cannot end another's Mission. Authenticating a confidential
client ({{Section 2.3 of RFC6749}}) does not establish that.
Authentication establishes who calls, and the recorded authorization
which Mission it may end.

Separating the ending from its reason lets other specifications
extend the lifecycle without changing this document:

- a specification that defines a further way a Mission ends, such as
  completion of the work, withdrawal by the approver, or supersession,
  registers a termination reason ({{iana-reasons}}), and the Mission
  is `terminated` with that reason; and
- a specification that defines a lifecycle a Mission can return from,
  such as a pause, registers a state ({{iana-states}}). A Mission in
  such a state is neither active nor terminated, and is never reported
  with a termination reason or `mission_error`; a refusal in it carries
  `mission_refusal` with the state's name, except a refused first
  issuance through an authorization code, which ends the Mission
  ({{gating}}).

A party that learns a Mission's state MUST treat every state other than
`active`, including one it does not recognize, as permitting no issuance
or reliance, and MUST treat `terminated`, with any reason, including one
it does not recognize, as an ended Mission.

When the authorization server ends a Mission it preserves the first
cause and time. Where a specification distinguishes completion,
abandonment, withdrawal, administrative termination and expiry, the
authorization server records the authenticated source of each report
or the authoritative deadline. Several causes can have the same
public reason. A failed attempt or restart alone establishes no
intent to abandon. Ending does not undo accepted effects.

## Acceptance Window {#window}

Issuance stops when a Mission ends ({{gating}}). The acceptance
window bounds resource access after that. It begins when the
authorization server commits the Mission's termination, or at the
Mission's `expires_at` if that is earlier, and for this protocol it
lasts at most 300 seconds. The 300 seconds include propagation, the
age of any reused observation of the Mission's state, and clock
tolerance. No acceptance window extends the Mission's `expires_at`;
clock tolerance allows only for clock error in measuring it.

The authorization server keeps the lifetime of every JWT access token
it issues under a Mission within the window ({{mission-claim}}),
and a token issued by exchange expires no later than its subject token
({{exchange}}), so an exchange cannot start a fresh interval.

A resource server MUST refuse an operation under a Mission at or after
the earlier of the Mission's `expires_at` and the end of the
acceptance window. It meets this by one of these methods:

- Local validation: it accepts a JWT access token until its `exp`,
  allowing a clock tolerance no greater than the window less the
  token's lifetime (`exp` minus `iat`).
- Introspection: it relies on an authenticated introspection
  response {{RFC7662}}. It can reuse a response only while the
  response's age, counted from the authorization server's
  observation and including transit through intermediate caches,
  fits within the window; a cache hit never resets that age.

A resource server MUST refuse further reliance on a Mission as soon as
it learns, from the authorization server, that the Mission has ended,
even when the token has time left. A resource server that cannot
establish the Mission's state within these bounds, because
introspection is unavailable or because it cannot bound delay or
clock error, MUST refuse the operation.

A specification selecting a shorter window defines how a client and
resource server learn its value and applicable method before relying
on it. Without such an agreement the client can rely only on the
upper bound above. A specification that defines an issuer
relationship ({{other-issuers}}) keeps every hop within the same
window.

For example, with synchronized clocks and a 60-second profile, a
local token expiring at 12:00:45 cannot be used at that instant. If
work ends at 12:00:00 and the resource server learns this at
12:00:05, it refuses from 12:00:05 even though the token has time
left.

# Mission Record Endpoint {#management}

An authorization server that implements this document offers a
Mission Record endpoint, which it advertises as
`mission_record_endpoint` ({{metadata}}). Each Mission has a URL at
the endpoint, at which `GET` and `DELETE` act: the endpoint URL
followed by `/` and the Mission Identifier as a path segment.

The endpoint acts as a protected resource. Where it accepts access
tokens that another authorization server issues, its protected
resource metadata {{RFC9728}} names that authorization server. The
endpoint validates issuer, audience, expiration, any sender binding
and the permissions below. It MUST refuse with HTTP 400 and
`invalid_request` ({{Section 3.1 of RFC6750}}) a request that carries
both an access token and client authentication. A TLS client
certificate presented with an access token is not client
authentication; at most it binds a certificate-bound access token
{{RFC8705}}. Responses carry `Cache-Control: no-store`.

A request for an access token for the endpoint is not a Mission
request. The token's audience is the endpoint URL, which the request
names with `resource` ({{RFC8707}}); it authorizes `GET` only when it
carries the scope value `mission:read`, and `DELETE` only when it
carries `mission:end`, in addition to the authorization below. A
valid endpoint token without the operation's scope value is
refused with HTTP 403 and `insufficient_scope`
({{Section 3.1 of RFC6750}}) before any Mission is looked up.
A caller authorized only to read cannot revoke.

Every request to the endpoint carries an access token issued for the
endpoint, except a `DELETE` that carries client authentication
instead (below). The access token is presented as {{RFC6750}} or, for
a DPoP-bound token, {{RFC9449}} describes. With no credentials the
endpoint returns HTTP 401 with a challenge and no error code. With an
invalid token or a token for another audience it returns HTTP 401
with `invalid_token` ({{Section 3.1 of RFC6750}}).

The authorization server MUST accept a `DELETE` that carries client
authentication ({{Section 2.3 of RFC6749}}) and no access token, so
that an authorized operator can stop a Mission when token issuance is
unavailable. The client authenticates by a method that uses no
request content, such as mutual TLS {{RFC8705}} or HTTP Basic
authentication in the `Authorization` header
({{Section 2.3.1 of RFC6749}}); a `GET` always carries an access
token. A failed client authentication receives the `invalid_client`
error response of {{Section 5.2 of RFC6749}}, with HTTP 401 when the
client authenticated through the `Authorization` header, unless its
method defines another error. Client authentication grants no
authority by itself.

The authorization server MUST authorize each operation separately,
reading a Mission (`GET`) and ending it (`DELETE`); authorization to
read never implies authorization to end. It MUST NOT authorize an
operation on a Mission unless:

- **Client-wide.** The access token was issued to the Mission's client
  acting for itself, with no resource owner, for example through the
  client credentials grant ({{Section 4.4 of RFC6749}}), and the
  authorization server has explicitly granted that client the
  operation on its own Missions, for example in its registration, or
  that Mission's ending authorization does ({{lifecycle}}). For
  `DELETE`, such a grant also needs the policy under which an ending
  authorization holds client-wide ({{lifecycle}}), whatever the
  Mission's renewal form. Being the Mission's client is not by itself
  such a grant.
- **Delegated.** For any other access token, including one issued to
  the Mission's client on behalf of a user, its policy authorizes the
  token's subject, such as the Mission's resource owner or an
  administrator, for that operation on that particular Mission, as the
  Mission's ending authorization does for a token issued to its client
  for its resource owner ({{lifecycle}}). A
  token issued to the client for one user authorizes nothing on
  another user's Mission unless the authorization server's policy
  authorizes the token's subject for that Mission.
- **Operator.** For a `DELETE` carrying client authentication, the
  authorization server has explicitly granted the authenticated client
  the ending of that Mission, individually, through an ending
  authorization not limited to the resource owner ({{lifecycle}}), or
  by a policy that covers it. For the Mission's own client, such a
  policy also needs the exclusive control under which an ending
  authorization holds client-wide ({{lifecycle}}). Authorization to
  read never carries it.

Under an accepted access token or client authentication, an unknown
Mission Identifier and one the caller is not authorized for both
return HTTP 404, so the endpoint does not reveal which identifiers
exist.

`GET` returns HTTP 200 and a JSON object with the Mission's `id`,
`issuer`, `state`, `expires_at`, and, for a terminated Mission,
`termination`. It also returns `authority_set` to a caller the
authorization server authorizes to read the Approved Authority.

`DELETE` moves a Mission that has not ended to `terminated` with
reason `revoked` and returns HTTP 204. A `DELETE` for a Mission that
has already ended changes nothing and returns HTTP 204. The
response confirms that the Mission has ended; it does not establish
which request ended it. Revocation never depends on a read.

This endpoint is the one operation that reads, and the one that
revokes, a Mission by its identifier that this document requires; a
specification that extends Missions reads and revokes through it
rather than through a route of its own. Further operations, such as
suspension, resumption, completion, or richer status reporting,
belong to the specifications that define them ({{extension-points}}).

# Disclosure of Mission Facts {#disclosure}

A Mission reference identifies work and authorizes nothing. An
authorized verifier obtains the association between a credential and
its Mission from a validated token or an authenticated response of
its issuer. For an opaque credential, the authorization server
retains the association for the audit period the deployment defines,
and can serve an audit lookup by a protected token identifier or a
retained issuance record. The authorization server MUST NOT make an
audit lookup depend on publishing raw credentials or on reporting an
inactive token as active at introspection {{RFC7662}}.

Beyond what this document or a specification that extends Missions
defines for the client and for every audience of a token, the
authorization server MUST disclose a fact of a Mission only to a
caller it authenticates and authorizes for that fact, whether this
document or another specification defines the fact. It gives a
resource server only the `authorization_details` entries that apply
to it ({{subset}}). A fact another specification defines serves audit
and correlation, and a resource server derives no authority from it:
a token's authority is its `authorization_details`, and any `scope`
value a specification bounds by the Approved Authority
({{rs-enforcement}}).

A member another specification adds to the JWT `mission` claim reaches
every audience of the token, so such a specification adds only a
member that every audience may see.

# Resource Server Enforcement {#rs-enforcement}

For an operation it protects under this document, a resource server:

1. validates the access token, from the token itself {{RFC9068}} or
   by introspection {{RFC7662}}, including any sender constraint;
2. requires the `mission` member, and requires `mission.issuer` to
   equal the token's issuer, which it trusts to issue Mission-bound
   tokens, unless a specification defines a relationship under which
   another issuer mints tokens for a Mission, such as across trust
   domains, and the resource server trusts the token's issuer under it;
3. treats the carried `authorization_details` as the authoritative
   statement of the token's authority, using only the entries that apply
   to it ({{subset}}): where several entries apply
   they are alternative grants, an entry it cannot fully enforce
   grants nothing, and it never combines parts of several entries to
   authorize one request;
4. grants nothing, for a Mission-governed operation, on the basis of
   a `scope` value the token carries, unless a specification bounds
   `scope` by the Approved Authority ({{extension-points}}); and
5. relies on the Mission's state in one of two ways ({{lifecycle}}):
   it introspects the token at use, and an active response shows that
   the Mission is active at that instant; or it accepts a JWT until its
   `exp`, and so may accept it for up to that time after the Mission
   ends. In both cases {{window}} applies. Local authorization
   policy can further restrict each operation.

A resource server MUST refuse an access token without the `mission`
member for a Mission-governed operation; otherwise a client holding an
ordinary token for the same resource would be unaffected when the
Mission ends. It refuses with HTTP 401, `invalid_token`, and the
`resource_metadata` parameter ({{Section 5.1 of RFC9728}}), and MUST
add `mission_denial` with the value `mission_required` when it has
established that the token is otherwise valid for it, addressed to it,
and presented by its holder ({{challenge}}). It declares
Mission-governed operations in that protected resource metadata:

`mission_required`:
: A boolean. `true` declares that the resource's protected operations
  are Mission-governed. Absent means `false`.

This declaration applies to the resource identified in the metadata.
A server with mixed requirements identifies protected operations
with distinct resource identifiers and corresponding metadata unless
another specification makes the finer policy discoverable. Local
enforcement applies even to a previously issued ordinary credential.

A client that receives `mission_denial` with `mission_required`
obtains a Mission-bound token, rather than another of the same kind. A
bare `invalid_token` is for a refusal where the resource server cannot
establish that distinction.

Denials distinguish four causes, because each calls for a different
response from the client:

- the Mission has ended: `invalid_token`, with a `mission_error`
  attribute ({{challenge}}) carrying the Mission's termination reason
  where the resource server has learned it; the client confirms the
  Mission's state at the authorization server, for example by a
  refresh, and then stops the work, since a resource server's
  `mission_error` alone is advisory;
- the Mission is in a state another specification registers:
  `invalid_token`, with a `mission_refusal` attribute ({{challenge}})
  carrying that state's name where the resource server has learned
  it; the client keeps its grant and acts on the state only as the
  authorization server reports it ({{gating}});
- the operation is outside the carried authority:
  `insufficient_scope` ({{RFC6750}}); the client obtains a token for
  the operation by renewal ({{lineage}}) where the Approved Authority
  covers it, and otherwise needs a new Mission; and
- only the credential failed: `invalid_token`; the client can obtain
  a new token while the Mission is active, where its form renews.

A resource server validates the token, including its sender
constraint, before it distinguishes these causes, so a party that
cannot present the token learns nothing about the Mission. Where more
than one applies, an ended Mission takes precedence. An
inactive introspection response does not tell a resource server
whether the credential or the Mission ended
({{Section 2.2 of RFC7662}}); it then responds `invalid_token` without
`mission_error`.

## Challenge Attributes {#challenge}

A resource server that refuses a request under this document adds
these attributes to the `WWW-Authenticate` challenge of the `Bearer`
({{Section 3 of RFC6750}}) or `DPoP` ({{Section 7.1 of RFC9449}})
scheme: `mission_denial` as {{rs-enforcement}} requires, and
`mission_error` or `mission_refusal` where it has learned the value
from an authenticated response of the authorization server, such as a
`GET` at the Mission Record endpoint under its own read authorization
({{management}}). An inactive introspection response supplies neither
value ({{rs-enforcement}}). The resource server adds an attribute only
to a response to
a token it has validated, including its sender constraint, and that
is addressed to it, so a party that cannot present the token learns
nothing from it:

`mission_denial`:
: Why a token the resource server could otherwise accept is refused.
  This document defines one value, `mission_required`: the token
  carries no `mission` member and the operation is Mission-governed. A
  client that receives it obtains a Mission-bound token. A client
  treats a value it does not recognize as giving no remedy beyond the
  error code's.

`mission_error`:
: The termination reason of the token's Mission, with
  `invalid_token`, where the resource server has learned it from the
  authorization server. A client confirms the Mission's state at the
  authorization server, for example by a refresh, before it stops the
  work, since the attribute alone is advisory.

`mission_refusal`:
: The state of the token's Mission, or a refusal value, with
  `invalid_token`, where the resource server has learned it from the
  authorization server. A client keeps its grant and acts only on what
  the authorization server reports ({{gating}}).

These attributes extend the auth-param space of the `Bearer` and
`DPoP` schemes, for which no IANA registry exists, so this document
requests no registration for them.

# Authorization Server Metadata {#metadata}

This document defines these authorization server metadata parameters
{{RFC8414}}:

`mission_supported`:
: A boolean. `true` declares that the authorization server accepts a
  Mission request that uses only this document's members from a
  client it authorizes for Missions. Its absence declares nothing
  about Missions issued under an extension or profile.

`mission_record_endpoint`:
: A URL: the Mission Record endpoint ({{management}}). REQUIRED when
  `mission_supported` is `true`, and wherever an advertised extension
  or profile that issues Missions requires the endpoint.

An extension or profile declares its support through the member its
specification defines, without becoming mandatory by that
declaration; a requirement for particular clients is part of their
registration or of a deployment agreement. An authorization server
that requires an extension or profile for every Mission advertises
that member and not `mission_supported`.

The authorization server lists the authorization details types it
accepts in a Mission request in `authorization_details_types_supported`
({{Section 10 of RFC9396}}).

# Extension Points {#extension-points}

A specification can extend Missions. It can add requirements,
authorization request parameters, record members ({{record}}),
members of the token response, of the introspection `mission` member,
of the JWT `mission` claim, and of the Mission Record endpoint's
responses, operations at that endpoint with the scope values that
authorize them, termination reasons and states ({{lifecycle}}),
refusal values ({{gating}}), comparisons for types of authorization
details ({{subset}}), and a bound on `scope` by the Approved Authority
so that a Mission-bound token can carry it. This document names where
several attach: a description of the work or a completion criterion,
as request parameters and record members ({{decision}}); approval by
another party or with no person at the decision ({{approval}}); other
creation paths ({{creation-paths}}); derived authority
({{derivation}}); token types for an exchange ({{exchange-types}});
delegation ({{delegation-exchange}}); grants for another client
({{another-client}}); and other issuers ({{other-issuers}}).

An extension using the exchange envelope to create a different
Mission MUST authenticate the source holder and independently
authorize the resulting grant. It MUST NOT treat wider authority as
a downscope or transfer an existing approval to a new client. The
creation path specifies which restrictions survive, when it
rechecks the predecessor and how retries recover one decision.

A specification replaces a rule of this document only where this
document says it can ({{approval}}, {{creation-paths}}, {{derivation}},
{{exchange-types}}, {{delegation-exchange}}, {{another-client}},
{{other-issuers}}). Whatever it adds or
replaces, a specification that extends Missions MUST NOT let any issuer,
including another issuer under {{other-issuers}}:

- issue an access token under a Mission that does not identify the
  Mission as {{mission-claim}} defines, or whose
  `authorization_details` do not meet the subset rule, or widen the
  Approved Authority;
- let a resource server permit a Mission-governed operation that the
  token's `authorization_details` do not cover, except through a
  `scope` value bounded by the Approved Authority as that
  specification defines;
- issue a token under a Mission that is not `active` at the instant of
  issuance, report a token as active at introspection while its
  Mission is not active, or reactivate an ended Mission;
- issue a refresh token outside the Mission's grant lineage, or renew
  a Mission whose renewal form does not permit it;
- issue a token under a Mission from another token under that Mission,
  by exchange or by redemption at another issuer, that expires later
  than that token or exceeds the
  bound the subset rule sets against it, or to a party that has not
  shown, as this document or that specification defines, that it
  holds that token;
- leave such a token unbound to the key of the party's proof of
  possession, where the request carries one, unless it is a grant for
  another client, bound to the client it names ({{another-client}}); or
- create a Mission without recording what decided it: an
  authenticated party, a named policy, or a standing approval that one
  of them gave.

A member another specification adds never grants authority, and a
member of the JWT `mission` claim never narrows what a resource server
enforces, since a resource server that does not understand a member
ignores it ({{mission-claim}}).

An authorization server's metadata shows which extensions it
implements, through the members each extension's specification
defines. Discovery alone cannot confirm that an extension applied to
a particular Mission: an authorization server that does not implement
the extension can ignore what the client sent for it and still create
the Mission. An extension that a client requires for the work defines
how the client confirms its use on that Mission. If that confirmation
is absent or inconsistent, the client MUST NOT use the result for the
work.

A specification registers the names of the record, claim,
introspection and endpoint response members it adds in the OAuth
Mission Members registry ({{iana-members}}), and of the authorization
request parameters and token response members it adds in the "OAuth
Parameters" registry ({{Section 11.2 of RFC6749}}), so independent
specifications do not collide.

## Writing an Extension {#authoring}

A specification adding a path identifies:

1. the input, its issuer and verifier, the applicable trusted
   decision and any need for fresh approval;
2. the association of external identifiers with the Mission,
   its lifetime and how ending reaches each issuer and resource;
3. the type's comparison, audience and operation checks, and how
   additional limits survive each supported path;
4. discovery, selection, confirmation, failure without downgrade,
   authorized disclosure and registry entries; and
5. the visible effects of a successful request, a refusal, a
   replay and an ending, including an unavailable dependency.

For example, a payment type could bind one merchant, currency and
maximum amount per operation in integer minor units. An unchanged
merchant and currency and a smaller maximum are decidable. Two
separate permissions cannot be combined. A server can bind a
work identifier returned beside the granted entries to the
Mission. A subsequent task naming another work identifier fails
even if its amount fits. The resource server needs the authenticated
association and enforceable entry, regardless of which application
proposed the work.

# Security Considerations {#security}

**The approval sets the ceiling.** The Approved Authority is fixed at
approval and the subset rule bounds every later token: a refresh by
the Approved Authority, and an exchange by the subject token, the
request, and the audience. A client cannot raise its authority by
refreshing past the approval, or recover authority by exchanging a
narrowed token. A narrowing
the type cannot compare is refused rather than guessed.

**Copied tokens.** Only the Mission's client, or a party a delegation
specification admits, exchanges, and only for a token it shows it
holds, and an exchange issues nothing that outlives
its subject token ({{exchange}}). A token carried to another issuer is
redeemed there once, only by a party that proves it holds it, and what
the receiving issuer issues is sender-constrained ({{other-issuers}},
{{extension-points}}). A resource server that receives a token
therefore cannot turn it into others. It cannot use a
sender-constrained token, lacking its key, and a bearer token works
only at its audiences; a bearer token with several
audiences can be replayed at each of them, within the entries that
apply there ({{subset}}).

**Refresh token theft.** A Mission's authority lasts as long as a
refresh token of its lineage can be used. For a confidential client, the
authorization server authenticates the client on refresh and verifies
that the refresh token was issued to it ({{Section 6 of RFC6749}}).
Where several users' devices can obtain the client's credentials, that
check does not separate them, and binding the refresh token to a
proof-of-possession key {{RFC9449}} does. The
security best current practice {{RFC9700}} applies. Under the `grant`
form, the renewal grant's specification bounds its theft, for example
by short lifetimes, single use and holder binding. Under the `none`
form, one opaque access token checked by introspection can carry the
Mission's authority to its `expires_at`; a sender constraint limits
its theft.

**Acceptance after ending.** A resource server can accept a token
issued before a Mission ended until the acceptance window closes: at
most 300 seconds after the authorization server commits the ending,
and never after the Mission's `expires_at` ({{window}}). A shorter
window that a specification defines, or introspection on each use,
narrows that interval.

**Endpoint authority.** Reading and ending a Mission at the Mission
Record endpoint require authorization independent of the Mission's
own tokens, so a party holding a stolen Mission-bound access token
can do neither, and a party that must stop the work does not need
the client's cooperation. A party holding a stolen refresh token can
end the Mission by revoking that token ({{lifecycle}}), which grants
it nothing. Each operation is authorized on its own, and a
client's identity alone authorizes neither: in a multi-user client,
one user's endpoint token reaches only the Missions its subject is
authorized for ({{management}}).

**Downgrade.** Without a Mission, a client's tokens are unaffected
when the work is withdrawn. A client that requested a Mission and got
none does not use the tokens for the work ({{requesting}}), the
authorization server issues no token for a Mission-governed resource
outside a Mission ({{governed}}), and a resource server refuses tokens
without a Mission for Mission-governed operations
({{rs-enforcement}}).

**Scope.** A Mission-bound access token carries no `scope`, and a
resource server grants nothing for a Mission-governed operation on the
basis of one, so `scope` cannot carry authority the approval did not
({{subset}}, {{rs-enforcement}}).

# Privacy Considerations {#privacy}

The Mission Identifier joins every token of a Mission, so any party
that sees several of them can link them; the identifier is opaque and
carries no information about the resource owner or the work. The
`mission` claim carries the identifier and issuer, and only such
further members as another specification adds for every audience of
the token ({{disclosure}}). The record
and the Approved Authority are disclosed at the Mission Record endpoint
only to authorized callers, and the endpoint's uniform 404 avoids
revealing which Missions exist.

# IANA Considerations {#iana}

The token claim, response parameters, `mission_error`, and the
Mission Lifecycle States and Mission Termination Reasons registries
below keep the names and fields Mission-Bound Authorization for OAuth
2.0 {{I-D.draft-mcguinness-oauth-mission}} gave them. This document is
their one registration; that document uses them. The Change Controller
for each registration and initial registry entry in this section is
the IETF.

## OAuth Parameters {#iana-oauth-parameters}

This document requests registration of the following in the "OAuth
Parameters" registry:

| Name | Usage location | Reference |
|---|---|---|
| `mission_expires_in` | authorization request | {{requesting}} |
| `mission_id` | token response | {{token-response}} |
| `mission_expires_at` | token response | {{token-response}} |
| `mission_error` | token response | {{gating}} |
| `mission_refusal` | token response | {{gating}} |
{: title="OAuth Parameters"}

## JSON Web Token Claims {#iana-jwt}

This document requests registration of the `mission` claim in the "JSON
Web Token Claims" registry {{RFC7519}}: Claim Name `mission`, Claim
Description "Mission reference", Change Controller IETF, Reference
{{mission-claim}}.

## Token Introspection Response {#iana-introspection}

This document requests registration of `mission` in the "OAuth Token
Introspection Response" registry, with Description "Mission reference"
and Reference {{mission-claim}}.

## OAuth Extensions Error {#iana-errors}

This document requests registration of the following in the "OAuth
Extensions Error" registry ({{Section 11.4 of RFC6749}}): Error name
`mission_refused`, Error usage location token error response, Related
protocol extension OAuth 2.0 Mission, Change
controller IETF, and Specification document {{gating}} of this
document.

## Authorization Server Metadata {#iana-as-metadata}

This document requests registration of `mission_supported` and
`mission_record_endpoint` in the "OAuth Authorization Server
Metadata" registry, with Reference {{metadata}}.

## Protected Resource Metadata {#iana-prm}

This document requests registration of `mission_required` in
the "OAuth Protected Resource Metadata" registry, with Reference
{{rs-enforcement}}.

## Mission Lifecycle States {#iana-states}

This document requests a new "Mission Lifecycle States" registry,
under Specification Required. Each registration gives a `Value`
matching `^[a-z][a-z0-9_]*$` not already registered, a `Terminal`
value, and a `Semantics` sentence that distinguishes the state from
every registered state. The initial values are `active` and
`terminated` ({{lifecycle}}); `terminated` is the one terminal state.
A state registered later is not terminal: it is one a Mission can
return to `active` from; {{lifecycle}} says how a party treats every
state other than `active`. No state takes the name of a registered
refusal value. A Designated Expert MUST reject a registration whose
governing specification attempts to redefine the rule that only
`active` permits issuance or reliance ({{lifecycle}}), rather than
adding a new value bound by it.

## Mission Termination Reasons {#iana-reasons}

This document requests a new "Mission Termination Reasons" registry,
under Specification Required. Each registration gives a `Value`
matching `^[a-z][a-z0-9_]*$` not already registered, a `Semantics`
sentence naming the event that ends a Mission with that reason, and a
`Members` list naming each further `termination` member the reason
defines, with its presence. The initial values are `revoked` and
`expired` ({{lifecycle}}), which define no further members.

## OAuth Mission Members {#iana-members}

This document requests a new "OAuth Mission Members" registry, under
Specification Required, for the names of members of the Mission Record
and its `termination` object, of the `mission` claim and introspection
member, and of the Mission Record endpoint's responses. Each
registration gives the name, where it appears, the Change Controller
and the defining specification. An additional use of a name updates
its entry and preserves its meaning. The initial
values, all defined in {{record}}, are `id` and `issuer` (record, claim,
introspection, endpoint); `expires_at` and `authority_set` (record,
endpoint); `state` and `termination` (record, endpoint, introspection
where disclosed); `client_id`, `sub`, and `created_at`
(record); and `reason` and `terminated_at` (`termination`).

## OAuth Mission Refusal Reasons {#iana-refusals}

This document requests a new "OAuth Mission Refusal Reasons" registry,
under Specification Required, with no initial values. Each
registration names a condition of the Mission as a whole, other than
a state, under which an issuance is refused while the Mission
continues, and what lifts it. No value equals the name of a registered
state.

--- back

# The Bounded Work Framework's Requirements {#bounded-work-mapping}
{:numbered="false"}

This appendix is informative. It maps the requirements of the
framework for approved bounded work
{{I-D.draft-liu-mcguinness-oauth-bounded-work}} to this document.

| Row in Section 5.1 of revision -00 | Rule and observable result |
|---|---|
| R1 | {{record}} and {{lineage}}. Two approvals for the same client and subject have distinct issuer-qualified references. Rotation preserves identity. |
| R2 | {{decision}} and {{record}}. More authority requires a fresh decision. A specification that extends Missions supplies the disclosed work, accountable approver, completion criterion and authorized verification for full coverage. Bare authority entries alone give partial coverage. |
| R3 | {{subset}} and {{rs-enforcement}}. An exchange cannot recover authority lost at an earlier hop. A type supplies any comparison beyond an unchanged entry. |
| R4 | {{gating}}. After ending, test every enabled issuance path, including at other issuers under {{other-issuers}}. |
| R5 | {{management}}. An authorized operator can end one Mission while token issuance is unavailable. Other Missions continue. |
| R6 | {{window}}. Verify denial at the cutoff and on earlier knowledge, including across issuers. |
| R7 | {{mission-claim}} and {{disclosure}}. An authorized verifier can associate a credential with one Mission. The deployment identifies its audit path. |
| R8 | {{management}}. Read state by identifier before and after ending. |
| R9 | {{governed}} and {{rs-enforcement}}. Discover the requirement and reject an ordinary token on a protected operation. |
{: title="Bounded work requirements"}

The framework distinguishes five causes of ending (Section 4.3 of
{{I-D.draft-liu-mcguinness-oauth-bounded-work}}). This document maps
them to the termination reasons `revoked` and `expired` ({{lifecycle}}),
and a specification can register further reasons ({{iana-reasons}}). A
specification that extends Missions supplies any additional cause
records and completion or abandonment operations. A party learning of
termination can stop without understanding the particular reason.

# Example {#example}
{:numbered="false"}

The client pushes an authorization request (line breaks for display):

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
&authorization_details=%5B%7B%22type%22%3A%22payment_initiation%22%2C
%22actions%22%3A%5B%22initiate%22%5D%2C%22locations%22%3A%5B
%22https%3A%2F%2Fpay.example.com%22%5D%7D%5D
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer
&client_assertion=eyJhbGciOiJFUzI1NiJ9...
~~~

After approval and code redemption, the token response:

~~~ json
{
  "access_token": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9...",
  "token_type": "DPoP",
  "expires_in": 240,
  "refresh_token": "rt_4mN8qV2xP7sL1tY9zB3k",
  "mission_id": "msn_K9iLTMIDFUiBucaPegc_B4lY",
  "mission_expires_at": "2026-11-20T09:00:00Z",
  "authorization_details": [
    {
      "type": "payment_initiation",
      "actions": ["initiate"],
      "locations": ["https://pay.example.com"]
    }
  ]
}
~~~

The access token's claims include:

~~~ json
{
  "iss": "https://as.example.com",
  "aud": "https://pay.example.com",
  "client_id": "agent-7",
  "iat": 1795078800,
  "exp": 1795079040,
  "mission": {
    "id": "msn_K9iLTMIDFUiBucaPegc_B4lY",
    "issuer": "https://as.example.com"
  },
  "authorization_details": [
    {
      "type": "payment_initiation",
      "actions": ["initiate"],
      "locations": ["https://pay.example.com"]
    }
  ]
}
~~~

A security tool ends the Mission, and the client's next refresh is
refused:

~~~ http-message
DELETE /missions/msn_K9iLTMIDFUiBucaPegc_B4lY HTTP/1.1
Host: as.example.com
Authorization: DPoP eyJhbGciOiJFUzI1NiJ9...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCJ9...

HTTP/1.1 204 No Content
~~~

~~~ json
{
  "error": "invalid_grant",
  "mission_error": "revoked"
}
~~~

# Document History {#document-history}
{:numbered="false"}

\[\[ To be removed from the final specification ]]

-00

- Initial version: the Mission without a description of the work,
  built from Rich Authorization Requests and the refresh token
  lineage, with the `mission` claim, the subset rule, Token Exchange,
  issuance gating and refusal signals, the refusal of tokens for
  Mission-governed resources outside a Mission, a lifecycle, an
  acceptance window of at most 300 seconds, a Mission Record endpoint
  with an operator path, one disclosure rule, challenge attributes, a
  hook for derived authority, and extension points bounded by limits
  no extension crosses, with registries for states, termination and
  refusal reasons, and members.
- A Mission's grant lineage starts at its client's first token
  response under the Mission and renews in the form fixed when the
  Mission is created: by refresh tokens, by a renewal grant another
  specification defines, or not at all. A lineage can hold several
  refresh tokens, and the refresh check refuses a replaced one. A
  client without a refresh token ends its Mission through the ending
  authorization recorded at creation, which holds client-wide only
  under explicit policy. A `none` Mission gives no direct grant, and a
  Mission created from another decides its own form.
- A refresh token that resolves to a Mission but does not belong to
  its grant lineage is refused `invalid_grant` with neither Mission
  member.
- Token Exchange admits a token type that a specification defines,
  named by `subject_token_type` and checked against its role, and
  refuses any other. A specification can define a grant for another
  client: one named redeemer, no resource access, bound to that
  client, and redeemed with client authentication and proof of
  possession. The requester-key binding applies to tokens for the
  requester's own use, and the subset rule judges a grant's entries by
  their approved resource audiences.
