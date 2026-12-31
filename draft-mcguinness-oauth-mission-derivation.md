---
title: "OAuth 2.0 Mission Derivation"
abbrev: "Mission Derivation"
category: std

docname: draft-mcguinness-oauth-mission-derivation-latest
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
 - derivation
 - proposal
venue:
  github: "mcguinness/mission-bound-authorization"
  latest: "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-derivation.html"

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  RFC6749:
  RFC8414:
  RFC9396:
  I-D.draft-mcguinness-oauth-mission-base:
    title: "OAuth 2.0 Mission"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-base.html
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
  I-D.draft-mcguinness-oauth-mission-intent:
    title: "OAuth 2.0 Mission Intent"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-intent.html
    author:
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

--- abstract

OAuth 2.0 Mission establishes a Mission's authority from the
`authorization_details` a client requests. This document is an
optional layer on it that adds two things: it records a submitted
request as a proposal and commits it, and, where a client submits no
proposal, it lets the authorization server derive candidate authority
from a mapping it trusts. On both paths the authorization server
presents concrete authority for approval and fixes it at the decision.

--- middle

# Introduction

OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}} answers how a Mission's authority
is approved, bounded, and ended. Its Approved Authority comes from the
`authorization_details` a client requests, narrowed under policy and
by the resource owner, and its "Derived Authority" hook lets another
specification supply candidate entries before approval.

This document answers where authority comes from when the request
alone does not say all of it:

- **A proposal.** When the client submits `authorization_details`, they
  are a proposal: the ceiling of what the Mission can approve. The
  authorization server records the proposal exactly as submitted and
  commits it, so a narrowed approval can be audited against what was
  sought ({{proposal}}).
- **A derivation mapping.** When the client submits none, the
  authorization server derives candidate entries from a mapping it is
  configured to trust, keyed on inputs it has verified, such as
  requested `scope` values or a verified task description
  ({{mapping}}).

On both paths the authorization server presents the concrete entries
it will grant, never the inputs alone, and the approval fixes them
({{presentation}}). A task description, a signature over one, or a
stated purpose never grants authority by itself.

This document keeps the names Mission-Bound Authorization for OAuth
2.0 {{I-D.draft-mcguinness-oauth-mission}} uses for the same facts:
`proposed_authority`, `proposal_hash`, and `policy_version`.

From OAuth 2.0 Mission Commitments
{{I-D.draft-mcguinness-oauth-mission-commitments}}, this document
requires only the Commitment construction scope, which defines the
anchor that `proposal_hash` carries ({{proposal}}).

## Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

This document uses the terms Mission, Mission request, Approved
Authority, and Mission Record from OAuth 2.0 Mission {{I-D.draft-mcguinness-oauth-mission-base}},
and authorization details from {{RFC9396}}.

Proposal:
: The `authorization_details` a client submits with a Mission request.

Candidate entries:
: The `authorization_details` entries the authorization server derives
  before approval, from a proposal or from a derivation mapping.

Derivation mapping:
: A lookup, configured at the authorization server, from verified
  inputs to `authorization_details` entries.

# Proposals {#proposal}

A Mission request that carries `authorization_details` submits a
proposal. The base's rules apply to it unchanged: each entry of the
Approved Authority is of the same type as a proposed entry and grants
no more than it ({{I-D.draft-mcguinness-oauth-mission-base}}). The authorization server refuses a
proposal with an entry of a type it does not support, or one that
fails its type's definition, with `invalid_authorization_details`
({{Section 5 of RFC9396}}), and never repairs a proposal by omitting
an entry.

The authorization server records the proposal on the Mission and
commits it:

`proposed_authority`:
: REQUIRED when a proposal was submitted, absent otherwise. An array:
  the submitted `authorization_details`, exactly as submitted.

`proposal_hash`:
: OPTIONAL. A string: the anchor of the commitment construction
  ({{I-D.draft-mcguinness-oauth-mission-commitments}}, Section "The
  Commitment Construction") with `typ` `mission-proposed-authority`, `iss`
  the Mission's issuer, and `value` the recorded `proposed_authority`.
  A Mission that records a proposal and not this member has the
  implied value computed over it. A recorded value MUST equal the
  implied value.

The proposal, the Approved Authority, and any description of the task
are committed separately, so the difference between what was sought
and what was approved stays visible.

# Derivation Without a Proposal {#mapping}

An authorization server that implements this document can accept a
Mission request that carries no `authorization_details`. It derives
candidate entries from a derivation mapping it is configured to trust,
keyed on inputs it has verified or authenticated:

- the requested `scope` and `resource` values;
- the client's registration;
- the structured members of a recorded task description another
  specification defines, where it permits them as keys, such as the
  `target_resources` and `purpose` of a Mission Intent
  ({{I-D.draft-mcguinness-oauth-mission-intent}}), never its free
  text, nor a member that specification limits to refusals or
  stricter treatment; or
- the members of a verified task description that another
  specification defines, such as an Intent Token, after the
  authorization server verifies it as that specification requires and
  trusts its issuer for that input.

A mapping MUST NOT select authority from an instruction, goal,
free-text task bounds or a purpose stated in prose, and MUST NOT infer
a key from natural language. Where an external credential
is used, its specification defines issuer trust, provenance, holder
proof, revocation, expiry, any cumulative checks and how a client
detects an ignored input. A verified signature alone cannot replace
the authorization decision.

The mapping is a lookup, not synthesis: no input grants authority by
itself, and a key yields only the entries the mapping lists for it.
The authorization server narrows the candidates under its policy. It
refuses, with `access_denied` ({{Section 4.1.2.1 of RFC6749}}), a
request whose mapping yields no candidates: one whose inputs match no
mapping, or whose candidates its policy, or a bound another
specification sets, removes entirely. Each Mission derived this way
takes its own approval.

A Mission derived from a mapping records which mapping applied:

`policy_version`:
: OPTIONAL. A string: an opaque identifier of the derivation policy in
  effect at the approval decision. The policy itself does not travel.

# Presentation and Approval {#presentation}

On both paths, the authorization server presents the candidate
entries, after its policy narrowing, as the authority it will grant,
in terms the resource owner can understand ({{I-D.draft-mcguinness-oauth-mission-base}}). It
never presents the inputs of a derivation mapping, or a proposal it
will narrow, in their place. The approval decision fixes the Approved
Authority; a change to the candidates before the decision requires
presenting them again.

# Disclosure {#disclosure}

No fact this document records is carried in the `mission` claim of a
JWT access token. An introspection response for a Mission-bound token
MAY carry `proposal_hash` as a member of its `mission` member, and the
Mission Record endpoint's `GET` response MAY carry
`proposed_authority`, `proposal_hash`, and `policy_version`, each under
the base's rule for disclosing Mission facts ({{I-D.draft-mcguinness-oauth-mission-base}}).

# Authorization Server Metadata {#metadata}

This document defines one authorization server metadata parameter
{{RFC8414}}:

`mission_derivation_supported`:
: A boolean. `true` declares that the authorization server implements
  this document, including derivation without a proposal. Absent means
  `false`.

A client sends a Mission request without `authorization_details` only
to an authorization server that advertises this member, since one that
does not refuses it ({{I-D.draft-mcguinness-oauth-mission-base}}). Which inputs a deployment's
mappings accept is deployment documentation.

# Security Considerations {#security}

**A mapping is an authority source.** A derivation mapping decides what
a Mission can be approved for. An over-broad mapping yields over-broad
candidates, which the presentation and the approval are the only
checks on. A deployment reviews its mappings as it reviews any grant
of authority.

**Inputs are not authority.** A task description, a signature over
one, a requested `scope` value or a Mission Intent's `purpose` selects
entries only through a mapping the authorization server trusts. A key
is a value the request carries, compared as the specification that
defines it requires; a key inferred from prose would let the client's
words, or text injected into them, choose authority. A verified Intent Token from
an issuer the authorization server does not trust for that input
selects nothing.

**Proposals are ceilings, not grants.** Recording a proposal does not
approve it; only the entries the resource owner approves become the
Approved Authority.

# Privacy Considerations {#privacy}

A proposal can describe the task in detail. It is disclosed only under
the base's rule for Mission facts. A `proposal_hash` over a short or
predictable proposal can be reversed by guessing it.

# IANA Considerations {#iana}

The Change Controller for the registrations in this section is the IETF.

This document requests registration of `mission_derivation_supported`
in the "OAuth Authorization Server Metadata" registry, Reference
{{metadata}}, and of `proposed_authority`, `proposal_hash`, and
`policy_version` in the "OAuth Mission Members" registry
({{I-D.draft-mcguinness-oauth-mission-base}}), as Mission Record
members that also appear in the Mission Record endpoint's response,
`proposal_hash` also in the introspection `mission` member, Reference
{{proposal}} and {{mapping}}.

--- back

# Document History
{:numbered="false"}

\[\[ To be removed from the final specification ]]

-00

- Initial version: proposals recorded and committed, derivation from a
  trusted mapping when no proposal is submitted, and presentation of
  concrete authority on both paths.
