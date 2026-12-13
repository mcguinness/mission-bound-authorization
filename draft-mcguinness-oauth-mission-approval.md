---
title: "Mission Deferred Approval for OAuth 2.0"
abbrev: "OAuth Mission Deferred Approval"
category: std

docname: draft-mcguinness-oauth-mission-approval-latest
submissiontype: IETF
workgroup: Web Authorization Protocol
number:
date:
consensus: true
v: 3
keyword:
 - oauth
 - mission
 - agent
 - authorization
 - approval
 - deferred
venue:
  github: "mcguinness/mission-bound-authorization"
  latest: "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-approval.html"

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  RFC9126:
  I-D.draft-ietf-oauth-deferred-token-response:
  I-D.draft-mcguinness-oauth-mission:
    title: "Mission-Bound Authorization for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-mission-approval-governance:
    title: "Mission Approval Governance"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-approval-governance.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026

informative:
  I-D.draft-mcguinness-oauth-mission-resource-access:
    title: "Mission Resource Access Profile for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-resource-access.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-approval-revision:
    title: "Mission Approval Revision for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-approval-revision.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-mission-shaping:
    title: "Mission Intent Shaping"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-shaping.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-mission-authority-server:
    title: "Mission Authority Server"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-authority-server.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-consent-evidence:
    title: "Mission Consent Evidence for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-consent-evidence.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-expansion:
    title: "Mission Expansion for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-expansion.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026

--- abstract

Mission-Bound Authorization for OAuth 2.0 (the "issuance profile")
records an approval event at which an Approver consents to a Mission's
derived Authority Set, but it treats that event as immediate. A human
review of an agent's Proposed Mission is often asynchronous. This
document defines an optional Mission Deferred Approval profile. It
profiles OAuth Deferred Token Response so a Mission approval can be
deferred and polled. Deferral relocates the issuance profile's
approval event to the asynchronous review surface and creates the
Mission record atomically with that decision rather than with the
authorization code. It relies on a core extensibility seam for
approval sequencing.

--- middle

# Introduction

Mission-Bound Authorization for OAuth 2.0
{{I-D.draft-mcguinness-oauth-mission}} (the "issuance profile") derives
an Authority Set from a submitted Mission
Intent and records an approval event at which an Approver consents to
that authority. It specifies what the approval commits, not how the
approval is obtained over time. One fact about agent approval is left
unspecified: a human Approver review is asynchronous. The agent submits
a Proposed Mission and must wait, sometimes for a long time, for a
decision.

This document supplies that. It profiles OAuth Deferred Token Response
{{I-D.draft-ietf-oauth-deferred-token-response}} (the "deferred
substrate") so a Mission approval can be deferred and polled.

A reviewer that will grant only a narrowed subset of the proposed
Mission resolves the deferral to `access_denied`, and the client submits
a fresh, narrower Mission Intent; an experimental companion defines an
in-place narrowing-revision handshake over this profile
({{I-D.draft-mcguinness-oauth-mission-approval-revision}}). Widening an
approved Mission is a different operation with its own fresh approval
({{I-D.draft-mcguinness-oauth-mission-expansion}}).

This document is optional. A deployment that obtains Mission approvals
synchronously is fully conformant to the issuance profile and is
unaffected by this document. It places no new requirement on the
issuance profile.

A deployment claims this profile only when it defers Mission approvals
under the deferred substrate. The approval event, the Authority Set,
the subset rule, and the integrity anchors are unchanged; this document
governs only how the approval is reached over time.

This profile is specific to the OAuth binding's authorization-code
ceremony. Under the standalone Mission Authority Server binding
({{I-D.draft-mcguinness-mission-authority-server}}), approval is
natively asynchronous and this re-sequencing is not needed.

This profile tracks an in-progress substrate. It depends normatively on
OAuth Deferred Token Response
({{I-D.draft-ietf-oauth-deferred-token-response}}), an OAuth working
group Internet-Draft whose details may change before publication, so
this profile is not yet a stable interface and will track the substrate
as it evolves. Synchronous Mission approval, which needs only the
issuance profile, is the stable path; deploy deferred approval for
evaluation rather than as a stable interface. This document is Standards
Track despite that posture because it tracks its substrate and
stabilizes with it.

# Relationship to the Issuance Profile {#issuance-relationship}

This document depends normatively on the issuance profile and on the
deferred substrate, and is not implementable alone. It reuses, without
restating, the issuance profile's Mission Intent, submission via PAR
{{RFC9126}}, authority derivation, approval event, subset rule, and
integrity anchors, and the deferred substrate's deferral response,
continuation polling, cancellation, and sender-constraint rules. It uses
the terms Agent (Client), Approver, Mission Issuer, Mission Intent, and
Authority Set as the issuance profile defines them, and `completion_mode`,
`deferral_code`, and the deferred grant type as the deferred substrate
defines them.

# Conventions and Terminology {#conventions}

{::boilerplate bcp14-tagged}

Proposed Mission:
: The Mission Intent and the Authority Set the Mission Issuer derived
  from it, pending an approval decision. This document uses
  "proposal" as shorthand for the Proposed Mission.

# Deferred Mission Approval {#deferred-approval}

A Mission approval MAY be deferred. The client submits the Mission
Intent through PAR as the issuance profile requires, and includes
`deferred` among the `completion_mode` values on the resulting token
request, opting in to the deferred substrate
({{I-D.draft-ietf-oauth-deferred-token-response}}). When the Mission
Issuer cannot decide the approval immediately, for example because it
routes the Proposed Mission to a human reviewer, it returns the
substrate's deferred response (`authorization_pending` with a
`deferral_code`) instead of a token, and the client polls with the
deferred grant type until the approval resolves to a Mission-bound token
response, `access_denied`, or `expired_token`.

## Sequencing the Approval Event {#deferred-sequencing}

The issuance profile's direct realization treats the approval event
as immediate: the Approver consents and the Mission record is created
atomically with issuance of the authorization code
({{I-D.draft-mcguinness-oauth-mission}}). For a deferred approval this
profile relocates that approval event without weakening it, moving it
to the asynchronous review surface:

1. The client submits the Proposed Mission via PAR {{RFC9126}} and the
   authorization request completes into a deferred state per the
   deferred substrate ({{I-D.draft-ietf-oauth-deferred-token-response}}).
2. Before approval only the pending request exists. The authorization
   artifact represents a pending authorization, never authority, and no
   Mission exists. A `deferral_code` and any PAR `request_uri` are
   pending-request state, not a grant.
3. The approval event executes on the asynchronous review surface. That
   surface MUST authenticate the Approver, satisfying both the
   deployment's published approval-authentication floor and any
   requested `acr_values`/`max_age` strength, exactly as the
   synchronous approval event requires
   ({{I-D.draft-mcguinness-oauth-mission}}).
4. The Mission record is created in the `active` state atomically with
   the approval decision, preserving the issuance profile's atomicity at
   the moved point.
5. Issuance then completes per the deferred substrate: the next poll
   resolves to a Mission-bound token response.

The creation commit of step 4 inherits the issuance profile's
effective-expiry recheck ({{I-D.draft-mcguinness-oauth-mission}},
Section "Mission Approval"). Where the effective expiry is at or
before the creation instant, as when the requested `intent.expires_at`
ceiling passed while the approval was pending, the Mission Issuer MUST
refuse creation atomically: no Mission exists, and the deferred
approval resolves to `denied` ({{state-machine}}). The next
authenticated poll returns `access_denied`, the deferred substrate's
outcome for a request that could not be granted. Its
`error_description` SHOULD say that the effective Mission expiry
passed; it is diagnostic only, and a client acts on the error code.
`expired_token` remains the outcome of the pending request's own
lifetime elapsing ({{pending-staleness}}), a different case.

This relocation uses the issuance profile's approval-event sequencing
seam ({{I-D.draft-mcguinness-oauth-mission}}, Section
"Extensibility"), which lets a companion profile relocate the approval
event relative to code issuance provided the steps and their
atomicity hold unchanged, and names this profile as such a companion.
What the approval commits is unchanged.

Deferral changes only the timing of the approval event. The Authority
Set the token is issued against, its `authority_hash`, and the recorded
consent are exactly as in a synchronous approval. A Mission revoked
between the approval decision and the resolving poll yields no token:
issuance gating derives only from an `active` Mission
({{I-D.draft-mcguinness-oauth-mission}}). Carrying the issuance
profile's unredeemed-code rule, when the client never polls and the
`deferral_code` is never redeemed, the authorization server (AS) SHOULD
revoke the orphaned
`active` Mission or allow it to expire
({{I-D.draft-mcguinness-oauth-mission}}).

## The Residual Front-Channel Ceremony {#front-channel}

The issuance profile runs the approval event as the OAuth
authorization-code flow initiated from the PAR-issued `request_uri`,
in ordered steps: authenticate the Approver, establish the Subject,
establish the authority source, establish the effective expiry, render
the derived Authority Set for consent, compute the integrity anchors,
and create the Mission record atomically with issuance of the
authorization code, rechecking the effective expiry at that commit
({{I-D.draft-mcguinness-oauth-mission}}). Under
deferral those steps divide between the front channel and the review
surface:

- Authenticating the Approver, establishing the Subject and the
  authority source, establishing the effective expiry, rendering for
  consent, and computing the integrity anchors all move to the
  asynchronous review surface and execute at the approval event
  ({{deferred-sequencing}}).
- The front channel establishes only the pending request. No Approver
  need be present at the authorization endpoint, and the endpoint MAY
  complete the authorization request into the deferred state and issue
  the authorization code without user interaction, because that code
  represents a pending authorization, not authority (step 2 of
  {{deferred-sequencing}}). The AS MUST still bind the code to the
  requesting client with PKCE (`S256`) or issue a DPoP-bound code, as
  the issuance profile requires for a front-channel code
  ({{I-D.draft-mcguinness-oauth-mission}}).
- Subject establishment occurs on the review surface, at the approval
  event, together with Approver authentication, not at the front
  channel; the AS MUST NOT take the Subject from unauthenticated client
  input ({{I-D.draft-mcguinness-oauth-mission}}).
- Creating the Mission record, the final step, executes atomically with
  the approval decision rather than with the code, with its
  effective-expiry recheck ({{deferred-sequencing}}).

## Deferred Approval State Machine {#state-machine}

A deferred approval is in one of these states: `pending`, `approved`,
`denied`, `expired`, or `cancelled`. The Mission Issuer starts a
deferred approval in `pending` and MAY move it to `approved` or
`denied`. A decision to approve whose creation commit fails the
effective-expiry recheck moves it to `denied`, never `approved`
({{deferred-sequencing}}). The pending lifetime elapsing moves it to
`expired`
({{pending-staleness}}), and client cancellation under the deferred
substrate moves it to `cancelled`
({{I-D.draft-ietf-oauth-deferred-token-response}}). `approved`,
`denied`, `expired`, and `cancelled` are terminal.

~~~ text
       submit (PAR + deferred)
                |
                v
           +---------+  deny             --> denied     (terminal)
           | pending |  lifetime elapsed --> expired    (terminal)
           +---------+  client cancels   --> cancelled  (terminal)
             |
   approve   |  (commit fails the expiry recheck --> denied)
             v
          approved  (terminal; Mission created active)
~~~

An experimental companion extends this state machine with a
`revision_required` state and a narrowing-revision handshake
({{I-D.draft-mcguinness-oauth-mission-approval-revision}}). Without it,
a proposal the reviewer will grant only in narrowed form resolves to
`access_denied`, and the client submits a fresh, narrower Mission
Intent via PAR {{RFC9126}}.

## Pending Lifetime and Staleness {#pending-staleness}

A deferred approval MUST carry a deployment-set maximum pending
lifetime, after which it resolves to `expired_token` per the deferred
substrate. That lifetime is the pending request's own, distinct from
the Mission expiry ceiling the creation commit rechecks
({{deferred-sequencing}}). Staleness of the proposal itself needs no
separate rule:
derivation is mechanical and happens once, at the approval event,
over the policy and capability catalog then in force
({{I-D.draft-mcguinness-oauth-mission}}), so the reviewer always
decides over an Authority Set derived and rendered under current
policy, never one derived under superseded policy.

## Approval Governance Record {#decision-set}

An enterprise review surface is often a governance layer: several
principals, a threshold rule, and a delegation-of-authority policy
may stand behind one deferred approval. Mission Approval Governance
({{I-D.draft-mcguinness-mission-approval-governance}}) defines the
Approval Governance Record for exactly that state, and it is
ceremony-independent: a deployment records it for a deferred approval
under this profile precisely as for a synchronous one. Where a profile
that adopts that document's recording triggers applies and a trigger
holds for a deferred approval, the issuer records the Approval
Governance Record joined by
`approval_event_id` and committed atomically with the approval
decision it governs; the pending window changes when the decision
happens, never what is recorded about it.

## Policy Completion {#policy-completion}

A pending approval can also complete under the `governed_policy`
standing-consent basis
({{I-D.draft-mcguinness-mission-approval-governance}}, Section "Governed
Policy Approval"). The Mission Issuer selects a configured governed
policy whose consented root admits the pending proposal, and the policy
decides it; no reviewer acts. This is not a relocated human decision, so
step 3 of {{deferred-sequencing}} does not apply: as under any
standing-consent basis, the standing consent and the policy's
adjudication supply the Approver's authentication, authorization, and
consent ({{I-D.draft-mcguinness-mission-approval-governance}}, Section
"Standing-Consent Instances"). The creation commit of step 4 runs at the
policy's decision, under that basis's activation checks and with its
Approval Governance Record, and keeps the effective-expiry recheck.

Nothing else about the deferral changes. Polling, cancellation,
client binding, and token delivery follow the deferred substrate and
this profile, and a completed activation moves the pending approval
to `approved` ({{state-machine}}). An evaluation that does not
authorize activation creates no Mission. The pending approval then
either remains open for a separately authenticated, full `direct`
approval by a human, or resolves to `denied`. That human path never
turns a failed `governed_policy` check into a `governed_policy`
activation: it is a `direct` approval event with its own record. Each
pending approval
resolves under one `approval_event_id`, so retried and concurrent
completions yield one Mission and one record. The client selects no
approval basis: this profile defines no grant or request parameter
for one.

## Queue Pressure {#queue-pressure}

Deferral turns the review surface into a queue a client can flood. The
Mission Issuer MUST bound the number of concurrent pending proposals
per (client, Approver) pair, refusing further submissions until the
queue drains. The Mission Issuer further:

- SHOULD collapse pending proposals carrying an identical
  `intent_hash` into a single review item;
- SHOULD rate-limit reviewer notifications; and
- SHOULD log a queue flood as a security event, alongside the
  decline-suppression detection the consent evidence profile
  describes ({{I-D.draft-mcguinness-oauth-mission-consent-evidence}}).

Collapsing identical proposals is a review-surface convenience and does
not merge their outcomes: one approval decision MUST resolve exactly
one pending approval, and the Mission Issuer MUST re-queue or deny the
others rather than mint a Mission for each. A single consent therefore
mints at most one Mission.

# Integration with the Mission Suite {#integration}

Consent evidence:
: Where a deployment records Consent Evidence
  ({{I-D.draft-mcguinness-oauth-mission-consent-evidence}}), a deferred
  approval produces evidence exactly as a synchronous one: an approval
  yields evidence with decision `approved` bound to the created
  Mission's anchors, and a denial yields evidence with decision
  `declined` over the proposal's anchors. The rendering the reviewer
  approved on the asynchronous surface is the disclosure the evidence
  commits.

Shaping:
:  A client-side shaper ({{I-D.draft-mcguinness-mission-shaping}})
  narrows the Mission Intent before submission, which reduces the chance
  a deferred review is refused. After an `access_denied` resolution, the
  shaper constructs the fresh, narrower Mission Intent the client
  resubmits.

Integrity anchors:
: The approval commits the proposal actually approved. The
  `intent_hash` and `authority_hash` are computed over the Mission
  Intent and Authority Set the Approver decided on; where the client
  submitted an authority proposal, `proposal_hash` commits it as
  submitted ({{I-D.draft-mcguinness-oauth-mission}}).

# Worked Example {#example}

In the ERP examples in this document, the operation contract identifies
`https://erp.example.com` as the operation target
({{I-D.draft-mcguinness-oauth-mission-resource-access}}). Actions and
constraints determine the permitted operations within that service.

Agent `s6BhdRkqt3`, acting for `alice`, proposes a Mission to reconcile
Q3 invoices with read access to the ERP. It submits the Mission Intent
through PAR with `mission_expires_in=86400` and this `mission_intent`
(shown before form encoding):

~~~ json
{"intent":{
  "goal":"Reconcile Q3 invoices.",
  "target_resources":["https://erp.example.com"],
  "expires_at":"2026-12-31T23:59:59Z"}}
~~~

The agent opts in to deferral on the token request:

~~~ http
POST /token HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA&
client_id=s6BhdRkqt3&
completion_mode=deferred
~~~

The Mission Issuer routes the Proposed Mission to `alice` for review and
defers:

~~~ http
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{ "error": "authorization_pending",
  "deferral_code": "dfc_7M2R4kP9sT1x",
  "expires_in": 600, "interval": 5 }
~~~

The agent polls with the deferred grant type. On review `alice`
approves the proposal. The Mission record is created `active`
atomically with her decision, and the next poll resolves to a
Mission-bound token:

~~~ http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{ "access_token": "eyJ...",
  "token_type": "DPoP",
  "expires_in": 300,
  "authorization_details": [
    { "type": "mission_resource_access",
      "resource": "https://erp.example.com",
      "actions": ["invoices.read"],
      "constraints": { "period": "2026-Q3" } } ],
  "refresh_token": "rt_7k9V2pL3...",
  "mission_intent_hash":
    "sha-256:3UXlq3I_St4bMUTUMpzOljaEUs7NtCi6Km9VGitbUSk",
  "mission_subject": {
    "iss": "https://as.example.com",
    "sub": "alice"
  },
  "mission_id": "msn_7Wq3nR8tV2xK5pL9yD4sB6zE1mC0fJ-",
  "mission_expires_at": "2026-12-31T23:59:59Z" }
~~~

The token carries the `mission` claim as the issuance profile defines
it. The agent verifies `mission_intent_hash` and `mission_subject`
before using the result and retains the required `mission_id` for
correlation ({{I-D.draft-mcguinness-oauth-mission}}). Had `alice`
approved only a subset, the deferral would resolve to `access_denied`
and the agent would submit a fresh, narrower Mission Intent, unless the
deployment runs the experimental revision companion
({{I-D.draft-mcguinness-oauth-mission-approval-revision}}).

A headless agent can drive the request itself. Agent
`ledger-reconciler`, with no user present, submits its Mission Intent
through PAR and sends the authorization request, which the endpoint
completes into the deferred state without user interaction
({{front-channel}}); the agent redeems the code with
`completion_mode=deferred` and polls as above. The Mission Issuer
routes the Proposed Mission to `adm_4Hq9Tz`, an administrator
authorized to approve for the workload principal
`agt_ledger_reconciler` and to activate its `service_owned` authority
source ({{I-D.draft-mcguinness-oauth-mission}}, Section "Mission
Approval"). On the review surface the administrator authenticates and
approves, and the Subject is established there as that workload
principal. The resolving poll returns a Mission-bound token whose
`sub` is `agt_ledger_reconciler` and whose `client_id` is
`ledger-reconciler`; the record names `adm_4Hq9Tz` as
`approval_basis.consent_principal`.

# Conformance {#conformance}

A Mission Issuer conforming to this profile MUST:

- support the deferred substrate for Mission approvals it defers;
- execute each human approval event it defers on the asynchronous
  review surface with the authentication the issuance profile
  requires ({{deferred-sequencing}});
- create the Mission record `active` atomically with the approval
  decision; and
- enforce the pending lifetime and staleness rules of
  {{pending-staleness}} and the queue bounds of {{queue-pressure}}.

A Mission Issuer that records Approval Governance Records for
deferred approvals, including every policy completion
({{policy-completion}}), does so under Mission Approval Governance's
conformance ({{I-D.draft-mcguinness-mission-approval-governance}}).

A client conforming to this profile MUST treat every pending response
as unapproved and poll the `deferral_code` per the deferred substrate.

# A Decision Awaiting Issuance {#approved-pending}

An approved creation awaiting release under a continuing Mission
refusal returns `authorization_pending` with `mission_refusal`.
Keep the decision final and the grant usable until its deadline.
Observe the polling interval and backoff. Ending resolves the poll
with `access_denied` and `mission_error`. A failed state lookup
releases nothing and asserts no cause.

Serialize cancellation with final release. If cancellation wins,
end any otherwise unreachable Mission created for this request.
Leave an existing Mission intact. Never reverse a committed issuance
when a later cancellation arrives.

# Security Considerations {#security-considerations}

The deferred substrate's security considerations apply in full,
including deferral-code entropy, sender-constraint continuity,
cancellation, and oracle resistance.

The asynchronous review surface is part of the consent path. It MUST
meet the approval event's authentication requirements, authenticating
the Approver against the published floor and any requested
`acr_values`/`max_age` strength
({{deferred-sequencing}}); deferring an approval does not lower the bar
the synchronous event sets. Approver routing and notification, how a
Proposed Mission reaches a reviewer and how the reviewer is alerted, are
deployment matters and are named as such here rather than specified.

An Approval Governance Record ({{decision-set}}) participates in the
approval before commitment and is evidence after it; its assertion
authentication and atomic-commitment rules live in Mission Approval
Governance ({{I-D.draft-mcguinness-mission-approval-governance}}).
The Mission record's `approval_basis.consent_principal` remains the
accountable principal every downstream check and projection uses.

# Privacy Considerations {#privacy-considerations}

A pending Proposed Mission reveals what authority an agent sought
before any approval exists. A Mission Issuer SHOULD treat pending
proposals and their resolutions as sensitive and retain them under the
same controls as other approval-event records.

# IANA Considerations {#iana}

This document has no IANA actions. The `deferred` completion mode and
the deferred grant type are registered by the deferred substrate
({{I-D.draft-ietf-oauth-deferred-token-response}}).

--- back

# Document History {#document-history}

\[\[ To be removed from the final specification ]]

- Show the lifetime and first delivery for a deferred approval (#2094).

- Changes requirements (#2094). Keep approved polling recoverable until final release.

- A policy-decided deferral cites Approval Governance's Approval Basis
  Contract for what a standing consent supplies, which states the same
  rule the OAuth binding does. No requirement changed (#1915).

- The Approval Governance Record is recorded for a deferred approval
  where a profile that adopts Mission Approval Governance's recording
  triggers applies and a trigger holds, matching that document's rule
  that the triggers bind only under an adopting profile (#1436).

- Policy Completion: a pending approval can complete under Mission
  Approval Governance's `governed_policy` basis, with the deferral's
  polling, cancellation, client binding, and token delivery unchanged
  and no client-selected approval basis. A policy evaluation that does
  not authorize activation leaves the request for a full `direct`
  human approval or `denied`, never a `governed_policy` activation
  (#1185).

# Acknowledgments
{:numbered="false"}

This document is part of the Mission-Bound Authorization for OAuth 2.0
work and profiles OAuth Deferred Token Response for asynchronous
Mission approval.
