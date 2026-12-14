---
title: "Mission-Bound Authorization Binding Profile"
abbrev: "Mission Binding Profile"
category: std

docname: draft-mcguinness-oauth-mission-binding-profile-latest
submissiontype: IETF
workgroup: Web Authorization Protocol
number:
date:
consensus: true
v: 3
keyword:
 - oauth
 - mission
 - profile
venue:
  github: "mcguinness/mission-bound-authorization"
  latest: "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-binding-profile.html"

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  I-D.draft-mcguinness-oauth-mission-anchors:
    title: "OAuth 2.0 Mission Anchors"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-anchors.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  RFC8414:
  RFC9728:
  I-D.draft-mcguinness-oauth-mission-base:
    title: "OAuth 2.0 Mission"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-base.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-intent:
    title: "OAuth 2.0 Mission Intent"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-intent.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-derivation:
    title: "OAuth 2.0 Mission Derivation"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-derivation.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-approval-ceremony:
    title: "OAuth 2.0 Mission Approval Ceremony"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-approval-ceremony.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-commitments:
    title: "OAuth 2.0 Mission Commitments"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-commitments.html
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

OAuth 2.0 Mission defines a minimal Mission: one approval of
authorization details, identified, bounded, gated, and ended through
standard OAuth surfaces. Independent layers add a description of the
work, an approval ceremony, and commitments, and each evolves on its
own. This document composes the base and those layers into
one profile for clients that need all three layers. Independent
specifications can cite the base directly. It names the documents a
conforming party implements, fixes the choices they leave to a
profile, adds one metadata member with which a server shows that it
applies the profile, and maps each part of the composed contract to
the document that defines it.

--- middle

# Introduction {#introduction}

OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}} is the smallest Mission:
the substrate for approved bounded work
{{I-D.draft-liu-mcguinness-oauth-bounded-work}} that others build on.
Layers extend it without changing it: OAuth 2.0 Mission Intent
{{I-D.draft-mcguinness-oauth-mission-intent}} records what the work is, OAuth 2.0 Mission Approval
Ceremony {{I-D.draft-mcguinness-oauth-mission-approval-ceremony}} governs who approves and how,
and OAuth 2.0 Mission Commitments {{I-D.draft-mcguinness-oauth-mission-commitments}} makes the
approval verifiable and citable. A different description of the work,
or a different approval model, can replace a layer without touching
the base.

A specification that needs all of this, such as one that relies on
the approved task, the accountable approver, and the authority
commitment together, needs one stable target rather than a list of
documents that evolve separately. This document is that target. It:

- names the documents a conforming party implements ({{composed}});
- fixes the choices those documents leave to a profile ({{choices}});
- defines one metadata member with which a server shows that it
  applies the profile to every Mission ({{conformance}}); and
- maps each part of the composed contract to the document and section
  that defines it, for specifications that cite it ({{map}}).

The composition is named after Mission-Bound Authorization for OAuth
2.0 {{I-D.draft-mcguinness-oauth-mission}}, whose contract it
re-expresses as a base and layers. The parts of that contract that no
layer defines yet are listed in {{not-composed}}.

## Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

This document uses the terms Mission, Mission request, Mission Record,
Approved Authority, and Mission-bound token from
{{I-D.draft-mcguinness-oauth-mission-base}}.

Composed document:
: A document this profile requires a conforming party to implement,
  or, for one the table marks optional, permits it to ({{composed}}).

# Composed Documents {#composed}

A conforming authorization server implements all of these, except a
document the table marks optional:

| Document | Role |
|---|---|
| OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}} | Base: the Mission, its record, issuance by code, refresh and Token Exchange, the subset rule, gating, lifecycle, the Mission Record endpoint, and resource server enforcement |
| OAuth 2.0 Mission Intent {{I-D.draft-mcguinness-oauth-mission-intent}} | Layer: the Mission Intent, its ceiling on resources, lifetime and audiences, and its confirmation |
| OAuth 2.0 Mission Approval Ceremony {{I-D.draft-mcguinness-oauth-mission-approval-ceremony}} | Layer: the Approver and Subject, approval authentication, authority sources, presentation, and the recorded approval |
| OAuth 2.0 Mission Commitments {{I-D.draft-mcguinness-oauth-mission-commitments}} | Layer: the authority commitment, the entry commitment, and the approval event identifier |
| OAuth 2.0 Mission Derivation {{I-D.draft-mcguinness-oauth-mission-derivation}} | Optional layer: proposals and derived candidates ({{choices}}) |
{: title="Documents this profile composes"}

Intent, Commitments, and, where it is implemented, Derivation compute
their anchors with OAuth 2.0 Mission Anchors
{{I-D.draft-mcguinness-oauth-mission-anchors}}, which a conforming
authorization server therefore also implements.

A conforming client and a conforming resource server implement the
roles each required document gives them. The roles of an optional
document apply when they use that layer.

# Profile Choices {#choices}

Where a composed document leaves a choice, this profile fixes it:

- **Every Mission is Intent-bound.** A Mission request under this
  profile MUST carry `mission_intent` ({{I-D.draft-mcguinness-oauth-mission-intent}}), and the
  authorization server MUST refuse one that does not with
  `invalid_request`. Another creation path qualifies only if it
  carries the Intent as {{I-D.draft-mcguinness-oauth-mission-intent}} requires, supplies the
  requested lifetime and authority under {{I-D.draft-mcguinness-oauth-mission-base}}, and
  preserves this profile's approval, commitments and first token
  response confirmations.
- **Configured mapping under the Intent.** Where the authorization
  server implements OAuth 2.0 Mission Derivation and advertises
  `mission_derivation_supported`, an Intent-bound Mission request can
  omit `authorization_details`. Derivation governs the mapping's
  inputs, presentation, and refusals
  ({{I-D.draft-mcguinness-oauth-mission-derivation}}, Section
  "Derivation Without a Proposal"), and the Intent's ceiling bounds
  both the derived candidates and an explicit proposal
  ({{I-D.draft-mcguinness-oauth-mission-intent}}, Section "The Intent
  Ceiling").
- **A Mission-governed client cannot drop the Mission.** An
  authorization server that registers a client as Mission-governed
  MUST refuse, with `invalid_request`, an authorization request from it
  that carries `authorization_details` without `mission_intent` or
  without `mission_expires_in`, so the client cannot drop the Intent
  or the Mission from a request that still carries
  `authorization_details`.
- **Every Mission records the approval and its commitments.** The
  Mission Record carries the facts of Mission Intent (`intent`,
  `intent_hash`), of Mission Approval Ceremony (`approver`, `subject`,
  `authority_source`, `approver_authentication`), and of Mission
  Commitments (`authority_hash`, `approval_event_id`).
- **The presentation shows the Intent with the approval.** The
  Intent's `goal`, `task_bounds`, and `target_resources` are among the
  facts the Approval Ceremony presents, so a change to any of them
  before the decision requires the Approver's consent to the changed
  context.
- **High-risk content in the Intent raises the approval floor.** For
  this profile, high-risk authority, as the Approval Ceremony defines
  it, also includes a Mission Intent whose content marks the work as
  high-risk,
  such as a cumulative consumption bound that an Intent member defined
  by a profile the authorization server implements expresses. The Approval Ceremony's
  approval-authentication floor therefore applies when either the
  Approved Authority or the Mission Intent carries high-risk authority.
- **The token response confirms both.** The response that first
  issues tokens under a Mission carries `mission_intent_hash` and
  `mission_subject`, and a client confirms each as its document
  states.

The client that receives the first token response verifies both
confirmations, including when a different party submitted the request.
It compares `mission_intent_hash` with the Intent it expects. For the
account, it either compares `mission_subject` with the account it
expects, or, where its flow lets the Approver choose the Subject during
approval, attaches the Mission to the returned pair
({{I-D.draft-mcguinness-oauth-mission-approval-ceremony}}, Section
"Confirming the Subject"). A creation path on which a different party
submits the request binds the request to the receiving client and
defines how that client obtains, through an authenticated channel, the
Intent it expects and any account it expects. A client MUST NOT attach
the Mission to an account or use its tokens for the work when either
confirmation is absent, when it cannot obtain the Intent it expects, or
when a returned value differs from the value it expects.

A direct approval uses the ceremony for that instance. A standing
activation applies the activation requirements of
{{I-D.draft-mcguinness-oauth-mission-approval-ceremony}}. Under this
profile the disclosed class also bounds each instance's Intent, so the
activation check that the instance fits the class covers its exact
Intent. The instance carries its own approval event and commitments.

An authorization server that offers a creation path that does not
apply this profile's choices, such as a template, device, or deferred
path that carries no Intent, does not apply this profile to every
Mission, so it does not advertise `mission_binding_profile_supported`
({{conformance}}), even when its authorization-code path conforms.
Each composed document's error responses, security considerations, and
privacy considerations apply unchanged.

# Conformance and Discovery {#conformance}

An authorization server that applies this profile to every Mission it
issues MUST advertise this metadata member {{RFC8414}}, and MUST NOT
advertise it otherwise:

`mission_binding_profile_supported`:
: A boolean. `true` declares that the authorization server implements
  every required composed document and applies this profile's choices
  ({{choices}}) to every Mission it issues. Absent means `false`.

It also advertises each composed document's own member:
`mission_supported`, `mission_intent_supported`,
`mission_approval_ceremony_supported`, and
`mission_commitments_supported`. Those four show only that the
documents are implemented, not that their choices apply to every
Mission: a server can implement all four and still issue Missions
without an Intent. A client relies on this profile's promises only at
an authorization server that advertises
`mission_binding_profile_supported`, and still confirms each Mission
through `mission_intent_hash` and `mission_subject` ({{choices}}), and
its commitments, where it relies on them, as OAuth 2.0 Mission
Commitments defines.
Those confirmations establish the client's own task and Subject, not
the authorization server's policy for other Missions, which the
metadata member declares.

A conforming authorization server offers one operation that reads,
and one that revokes, a Mission by its identifier: the base's Mission
Record endpoint.

A resource server declares Mission-governed operations with
`mission_required` in its protected resource metadata {{RFC9728}}, as
the base defines.

Apart from `mission_binding_profile_supported`, this profile defines
no parameter, claim, or error code.

# Citation Map {#map}

A specification that builds on Mission-Bound Authorization cites this
profile, or the composed document and section the map names. The map
lists the parts of Mission-Bound Authorization for OAuth 2.0 that the
family's specifications cite most, with the number of named-section
citations each received.

| Contract part (citations) | Defined in |
|---|---|
| Resource Server Enforcement (16) | Base, "Resource Server Enforcement" and "Challenge Attributes", in part: `mission_denial` defines only `mission_required` here, and Mission-Bound Authorization's values, `insufficient_user_authentication`, and the rule against inferring the approved agent from `client_id` are not composed |
| Integrity Anchors (15) | Anchors, "Anchors"; Commitments, "The Authority Commitment"; Intent, "The Intent Anchor"; optional Derivation, "Proposals" (`proposal_hash`) |
| Mission Approval (13) | Base, "Approval and Creation"; Approval Ceremony, in part: the Ceremony states the checks an activation under a standing approval makes, and standing consent management, including the record members that hold an activation's actor, time, policy version and prior decision, is not composed |
| Mission Authority (13) | Base, "Approval and Creation"; Intent, "The Intent Ceiling"; optional Derivation, "Proposals" and "Derivation Without a Proposal", in part: declared transformation capabilities are not composed |
| Mission Termination (13) | Base, "Lifecycle" and "The Mission Record", in part: termination when the Subject is deprovisioned is not composed |
| Principals and Approval Basis (12) | Approval Ceremony, "Principals" and "The Recorded Approval", in part: the Ceremony records a lighter `approver`, and `approval_basis` with its `consent_principal` is not composed |
| Subset Rule (12) | Base, "The Subset Rule" |
| Issuance Gating (12) | Base, "Issuance Gating", where `mission_error` reports only an ended Mission and `mission_refusal` a refusal while it continues. The minimum checks for issuance paths a companion defines are not composed |
| Mission Record (10) | Base, "The Mission Record", with the facts each layer records, in part: shared member names match Mission-Bound Authorization for OAuth 2.0 (`authority_set`, `created_at`), and optional Derivation defines `policy_version`; the base's `sub` has no counterpart in that document's record, and `approval_basis` is not composed |
| Submitting a Mission Intent (9) | Intent, "Requesting an Intent-Bound Mission" and "The Submission Envelope"; Intent also sets the conditions for direct submission on other creation paths |
| Revocation (8) | Base, "Lifecycle" and "Mission Record Endpoint": revoking a refresh token ends the Mission, and an authorized operator ends one at the record endpoint |
| Binding the Mission to the Grant (8) | Base, "Mission Grant Lineage", in part: one lineage per Mission, started at the Mission's client's first token response under it; further grant bindings and the consent-reuse rule are not composed |
| Caller Authorization and Minimization (8) | Base, "Disclosure of Mission Facts"; each layer's "Disclosure" for its own members |
| Mission State via Token Introspection (7) | Base, "Mission Record Endpoint" (`GET`); introspection reports activity, not the Mission's state |
| Intent Submission Evidence (7) | Intent, "The Submission Envelope", in part: the evidence element shape and the required-evidence hook are not composed |
| Mission-Bound Token Issuance (6) | Base, "Mission-Bound Tokens", in part: scope projection, claim reservation, and the exact echo of the granted `authorization_details` are not composed |
| Mission Lifecycle (6) | Base, "Lifecycle" |
| Commitment Mechanisms (5) | Commitments, "Other Commitments"; Anchors, "Anchors" |
| Authority Sources (5) | Approval Ceremony, "Authority Sources" |
| Consent Binding (5) | Not composed: its citers rely on the `authority_hash` trust analysis, which no composed document carries; Approval Ceremony, "Presenting the Approval" and "Changes Before the Decision" carry only the presentation rules |
| Mission Claim (3) | Base, "The mission Claim", in part: the claim carries `id` and `issuer`, and its `expires_at` member is not composed |
| Self-Exchange Down-Scoping (3) | Base, "Token Exchange" |
| Extensibility (2) | Base, "Extension Points"; Commitments, "Other Commitments" |
{: title="Where each cited part of the contract is defined"}

Several of these parts are re-expressed rather than copied, and their
details differ from Mission-Bound Authorization for OAuth 2.0; a
citing specification checks the composed section it cites. In
particular, a specification that relies on the original proposal
requires the optional Derivation layer and a request that supplied
a proposal.

Other cited parts map as follows. Authorization Server Metadata and
Protected Resource Metadata are the base's "Authorization Server
Metadata" and "Resource Server Enforcement", with the members renamed
`mission_supported` and `mission_required`. Authority Proposal is
composed through the optional OAuth 2.0 Mission Derivation.
Delegation Constraints, Claim Reservation, and Error and Challenge
Mapping are not composed ({{not-composed}}).

The composed documents are the one home of the Mission wire contract:
the Mission request (`mission_expires_in`, with `mission_intent` under
this profile), the token response members, the `mission` claim, the
refusal signals (`mission_error` only for an ended Mission, and
`mission_refusal` with the error for the issuance path while it
continues),
discovery (`mission_supported`, `mission_required`, and this profile's
`mission_binding_profile_supported`), and the registries. They keep
the names of Mission-Bound Authorization for OAuth 2.0 wherever the
meaning survives. That document keeps only the capabilities this
profile leaves there ({{not-composed}}) and cites the composed
documents for the rest. A specification that moves its citation here
checks each composed section it cites.

# Parts Not Yet Composed {#not-composed}

No layer defines these parts of Mission-Bound Authorization for OAuth
2.0 yet, so this profile does not include them. A specification that
needs one cites that document for it until a layer defines it:

- **Standing consent management**: template issuance, policy
  distribution and the wire representation of `approval_basis`.
- **Declared transformation capabilities.** The authority proposal,
  `proposal_hash`, and configured-mapping derivation are composed
  through the optional OAuth 2.0 Mission Derivation ({{choices}}).
- **Delegation**: designation, delegated exchange, instance context,
  and delegation constraints.
- **Cross-domain**: claim reservation, issuer-only members, and
  introspected consumption.
- **Scope projection.**
- **Further termination reasons**, such as supersession, which a layer
  registers in the base's termination reasons registry.
- **Error and challenge mapping** as one table, and conformance roles.
- **Rules keyed to this profile's metadata member**: a client that
  requires this profile never falling back to a bare OAuth request; an
  authorization server that advertises the member publishing
  `pushed_authorization_request_endpoint` and advertising
  `authorization_details_types_metadata_endpoint`; and the exact echo
  of the granted `authorization_details` in every token response.
- **Guarantees no composed document carries**: termination
  when the Subject is deprovisioned; the consent-reuse rule; the
  `mission_denial` values `insufficient_authority` and
  `constraint_unrecognized`, and `insufficient_user_authentication`; the claim's `expires_at`;
  `mission.state` in an inactive introspection response; the Mission
  Intent Members registry; the evidence element shape and the
  required-evidence hook. Specific back-channel transports are
  defined by their creation paths.

When a layer for one of these exists, a revision of this profile can
compose it.

# Security Considerations {#security}

This profile composes documents without relaxing any of them, so each
document's security considerations apply. Requiring all four documents
together means every Mission carries a recorded description of the
work, which its client confirms, an authenticated and recorded approval, and verifiable
commitments; a deployment that implements only some of them does not
conform and gets only the guarantees of the documents it implements.

# Privacy Considerations {#privacy}

Each composed document's privacy considerations apply. Composing them
records the Intent, the Approver, the Subject, and the commitments for
every Mission, so every record holds personal data and every
disclosure rule of the composed documents applies to it.

# IANA Considerations {#iana}

This document requests registration of
`mission_binding_profile_supported` in the "OAuth Authorization Server
Metadata" registry, Reference {{conformance}}.

--- back

# Document History {#document-history}
{:numbered="false"}

\[\[ To be removed from the final specification ]]

-00

- Initial version: Mission-Bound Authorization composed from OAuth 2.0
  Mission and the Intent, Approval Ceremony, and Commitments
  layers, with profile choices and a citation map.
- The client verifies an expected account or attaches the one chosen
  in the ceremony; the not-composed list names the binding rules keyed
  to the profile's metadata member.
