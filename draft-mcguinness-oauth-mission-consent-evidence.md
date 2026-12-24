---
title: "Mission Consent Evidence for OAuth 2.0"
abbrev: "OAuth Mission Consent Evidence"
category: std

docname: draft-mcguinness-oauth-mission-consent-evidence-latest
submissiontype: IETF
workgroup: Web Authorization Protocol
number:
date:
consensus: true
v: 3
keyword:
 - oauth
 - mission
 - consent
 - authorization
 - evidence
venue:
  github: "mcguinness/mission-bound-authorization"
  latest: "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-consent-evidence.html"

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  BCP47:
  RFC3339:
  RFC6234:
  RFC6749:
  RFC6838:
  RFC7515:
  RFC8259:
  RFC8785:
  RFC9126:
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
  I-D.draft-mcguinness-oauth-mission-resource-access:
    title: "Mission Resource Access Profile for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-resource-access.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026

informative:
  I-D.draft-mcguinness-mission-architecture:
    title: "An Architecture for Mission-Bound Authorization"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-architecture.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  RFC8725:
  RFC8792:
  I-D.draft-mcguinness-oauth-mission-template:
    title: "Mission Template for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-template.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-mission-audit:
    title: "Mission Audit Transparency"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-audit.html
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
  I-D.draft-mcguinness-mission-security-model:
    title: "Mission Security Model"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-security-model.html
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
  I-D.draft-mcguinness-mission-aauth:
    title: "Mission Context Binding for AAuth"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-aauth.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-oauth-mission-discharge:
    title: "Mission Entry Discharge for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-discharge.html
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
  I-D.draft-mcguinness-oauth-mission-approval-revision:
    title: "Mission Approval Revision for OAuth 2.0"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission-approval-revision.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026
  I-D.draft-mcguinness-mission-runtime:
    title: "Mission-Bound Runtime Enforcement"
    target: https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-mission-runtime.html
    author:
      -
        ins: K. McGuinness
        name: Karl McGuinness
    date: 2026

--- abstract

Mission-Bound Authorization for OAuth 2.0 commits the approved Mission
Intent and Authority Set, but does not commit the exact consent
disclosure shown to the Approver. This document defines an optional
Consent Evidence profile. It specifies a structured consent disclosure
object, a `consent_rendering_hash` integrity anchor, and a signed
Consent Evidence object that records the structured disclosure the
authorization server rendered or committed to rendering, which Approver
it recorded as deciding, which Mission authority the disclosure
corresponded to, and which notices or material risks it carried.
Evidence is recorded for approved, declined, and narrowed
(revision-required) decisions, so declines and narrowing negotiations
are visible to audit, not only approvals. A rendering-assurance ladder
lets a deployment raise assurance by degrees, from a recorded
disclosure through deterministic re-rendering and attested rendering
to a confirmation signed by the Approver's authenticator over the
disclosure commitment. The profile lets an auditor reconstruct the
recorded approval surface without making the disclosure itself an
authority grant.

--- middle

# Introduction {#introduction}

Mission-Bound Authorization for OAuth 2.0
{{I-D.draft-mcguinness-oauth-mission}} (the "issuance profile") binds a
Mission to an approval event and commits two objects: the approved
Mission Intent and the approved Authority Set. It deliberately notes a
remaining gap: the exact consent disclosure rendered to the Approver is
not itself committed.

This document narrows that gap. It defines a structured consent
disclosure object and a Consent Evidence object. The disclosure object
is what the authorization server renders or commits to rendering. The
evidence object records the approval event, the rendering context, the
Mission anchors, and an integrity envelope over the evidence.

This profile commits the structured disclosure that the authorization
server says it rendered, and binds it to the same Mission anchors used
for authority. What no server-side commitment can prove, that the
pixels presented to the Approver matched the committed object, is the
what-you-see-is-what-you-sign problem this profile names and bounds in
{{rendering-assurance}}. What this profile provides is a durable,
integrity-protected record that ties a specific structured disclosure
to a specific approval decision and Authority Set, so that divergence
between the recorded disclosure and the enforced authority becomes
detectable in audit.

How much a deployment can narrow the rendering gap is not
all-or-nothing. This profile defines a ladder of rendering assurance
({{rendering-assurance}}) whose rungs move the trust from an unbounded,
unverifiable rendering layer toward the Approver's own authenticator
signing the exact disclosure commitment, letting the deployment pick
the assurance its threat model needs.

Conformance to this profile is the ladder's floor, Rung 0
({{rendering-assurance}}), plus the floor duties this profile attaches
to it:

- commit the structured disclosure object, rendered within the
  translation floor ({{intent-translation}});
- bind it to the Mission anchors;
- sign the evidence;
- carry the high-risk material notices with their acknowledgments; and
- record the interrogation offered ({{interrogation}}).

What conformance requires is that what was shown is committed and
reconstructible; everything past that is a rung or a SHOULD, the
broader material-notice discipline and delta rendering as
recommendations and each rung above Rung 0 as a named optional claim
({{conformance}}).

Consent Evidence does not grant authority. Authority remains the
approved Mission and its Authority Set under
{{I-D.draft-mcguinness-oauth-mission}}. Consent Evidence lets auditors
verify that the recorded approval surface corresponded to the authority
later enforced.

# Scope

This document defines:

- the consent disclosure object ({{consent-disclosure}});
- the Intent Translation floor, rendering committed authority as
  natural language ({{intent-translation}});
- Disclosure Interrogation, the Approver's question channel over the
  disclosure ({{interrogation}});
- the `consent_rendering_hash` commitment ({{consent-rendering-hash}});
- the Consent Evidence object ({{consent-evidence}});
- binding and recording rules for initial approval, expansion approval,
  declined, and revision-required events ({{binding-to-mission}});
- retention and audit reconstruction requirements ({{audit}}); and
- conformance for a Consent-Evidence-capable Mission Issuer
  ({{conformance}}).

This document does not define user-interface layout, a legal consent
standard, or any new OAuth grant. The translation floor constrains what
a rendering expresses, not how it is laid out. It does not change the Authority Set
or Mission lifecycle. Under the standalone Mission Authority Server
binding ({{I-D.draft-mcguinness-mission-authority-server}}), the
Mission Authority Server is the committing Mission Issuer and this
profile composes with it unchanged; under its own binding, the AAuth
Person Server is likewise the committing Mission Issuer
({{I-D.draft-mcguinness-mission-aauth}}).

## Evidence Model {#evidence-model}

This profile separates three artifacts:

1. the Mission Intent and Authority Set, which define what is being
   approved under {{I-D.draft-mcguinness-oauth-mission}};
2. the Consent Disclosure object, which defines in structured form what
   the authorization server rendered or committed to rendering for the
   Approver; and
3. the Consent Evidence object, which records the approval or decline
   event and integrity-protects the disclosure commitment.

Only the approved Mission grants authority. The disclosure and evidence
objects prove the approval surface and are audit artifacts.

This profile renders and records the approved semantic Intent, never
the inbound Mission Intent Submission envelope: raw Intent Submission
Evidence artifacts presented at admission
({{I-D.draft-mcguinness-oauth-mission}}) are not embedded in the
disclosure or the Consent Evidence object, and the verified facts
they yield land on the Mission record's `submission_evidence`.

Material verified provenance is nonetheless part of the approval
surface ({{I-D.draft-mcguinness-oauth-mission}}, Section "Submission
Processing Order"): the disclosure commits it through
`submission_provenance_hash` ({{consent-disclosure}}), covered by
`consent_rendering_hash`, so the recorded rendering proves which
provenance supported the decision.

# Conventions and Terminology {#conventions}

{::boilerplate bcp14-tagged}

This document uses JSON {{RFC8259}} for the disclosure and evidence
objects. JCS {{RFC8785}} is used when computing
`consent_rendering_hash`. An example line too long for the page is
folded with the single backslash strategy of {{RFC8792}}.

The terms Mission, Mission Intent, Authority Set, Mission Issuer,
Approver, and approval event are used as defined in
{{I-D.draft-mcguinness-oauth-mission}}.

Consent Disclosure:
: A structured object describing the approval surface rendered to the
  Approver.

Consent Evidence:
: A durable, integrity-protected record of the consent disclosure and
  approval event.

# Consent Disclosure Object {#consent-disclosure}

A Consent Disclosure object has these members:

`disclosure_id`:
: REQUIRED. A string. Unique identifier for this rendered disclosure.

`source_hashes`:
: REQUIRED. An object containing the `intent_hash` and
  `authority_hash` values the disclosure corresponds to, and, when the
  client submitted an authority proposal, the `proposal_hash` value
  ({{I-D.draft-mcguinness-oauth-mission}}). The disclosure
  object carries these hashes rather than the full `mission`
  container ({{consent-evidence}}) because it is constructed before
  approval commits the Mission: the Mission `id` and lifecycle do not
  yet exist, and the disclosure can commit only to the proposed Intent,
  the submitted proposal, and the Authority Set it actually renders. The Consent Evidence object,
  recorded at or after the decision, carries the resolved `mission`
  container with `id`, `issuer`, and the same anchors. For an approval
  whose consented object is not a Mission (a Mission Template ceiling,
  {{I-D.draft-mcguinness-oauth-mission-template}}), `source_hashes`
  carries the consented object's committed anchor instead.

`submission_provenance_hash`:
: REQUIRED when the approved submission carried Intent Submission
  Evidence ({{I-D.draft-mcguinness-oauth-mission}}); absent
  otherwise. A string. The commitment to the normalized verified
  provenance the Mission records as `submission_evidence`: the
  issuance profile's anchor envelope with `typ`
  `mission-submission-evidence-v1` and `value` the
  `submission_evidence` array, canonicalized with JCS {{RFC8785}},
  hashed with SHA-256, and encoded like `consent_rendering_hash`
  ({{consent-rendering-hash}}). Raw evidence artifacts stay out of
  the disclosure ({{evidence-model}}); this member makes the
  material verified provenance a committed part of the approval
  surface, covered by `consent_rendering_hash`.

`template_id`:
: REQUIRED. A string identifying the disclosure template.

`template_version`:
: REQUIRED. A string identifying the template version.

`rendering_template_digest`:
: OPTIONAL. A string committing the disclosure template content bytes,
  in the integrity-anchor encoded form of
  {{I-D.draft-mcguinness-oauth-mission}}. REQUIRED for a deployment
  claiming Rung 1 or above ({{experimental-rungs}}), so the template a
  verifier retrieves is bound to the one used to render this disclosure.
  It commits the rendering template, never a consented object: a
  Mission Template's own anchor
  ({{I-D.draft-mcguinness-oauth-mission-template}}) rides in
  `source_hashes` as the committed anchor of the object consented to.

`locale`:
: REQUIRED. A string identifying the locale used for presentation, a
  language tag under BCP 47 {{BCP47}}. The model is one locale, one
  disclosure, one hash: a deployment that presents the disclosure in
  multiple locales commits one disclosure per locale presented, each
  with its own rendering hash.

`mission_summary`:
: REQUIRED. An object presenting the task to the Approver. It MUST carry
  the rendered `goal`, the rendered effective `expires_at` (with the
  requested `intent.expires_at` beside it when the two differ, per the
  issuance profile's approval rendering,
  {{I-D.draft-mcguinness-oauth-mission}}), a display of the
  Subject, and a display of the Approver. Presentation wording is free.

`authority_summary`:
: REQUIRED. An array with exactly one element per
  `mission_resource_access` entry of the derived Authority Set the
  disclosure presents for decision. Each element carries:

  - the entry's `resource`;
  - its `actions`;
  - the rendered form of each `constraints` key together with its
    value;
  - the delegation summary, when the entry permits delegation; and
  - the consumption bounds, when the entry carries them.

  This is the consent object: per the issuance profile
  ({{I-D.draft-mcguinness-oauth-mission}}), the Approver consents to
  the derived authority, with `mission_summary` as context.
  Presentation wording is free; coverage is normative. An array that
  omits an entry, a constraint, a delegation right, or a consumption
  bound is not faithful, and a verifier can check the rendered set
  against the committed Authority Set. When the client submitted an
  authority proposal, the issuance profile requires the rendering to
  distinguish the entries the client proposed from any narrowing or
  restructuring the authorization server (AS) applied
  ({{I-D.draft-mcguinness-oauth-mission}}); a disclosure for such a
  Mission carries that distinction in its rendered elements. A
  disclosure that renders
  `mission_summary` without a faithful `authority_summary` does not
  conform.

`material_notices`:
: REQUIRED. An array, possibly empty. Notices that materially affect
  the Approver's decision. A notice SHOULD be included for each
  material-notice condition present, as listed in
  {{material-notices}}.

`risk_summary`:
: OPTIONAL. An array of objects, each with a `dimension` and a
  `statement`. When present, it MUST cover the risk dimensions the
  disclosure rules name (irreversibility, spend, delegation, and data
  access) when the Authority Set carries them. When present, it MUST
  also identify, as dimensions, the material-notice conditions
  ({{material-notices}}) present in the Authority Set.
  `material_notices` remains the REQUIRED carrier of material risk;
  `risk_summary` is a rendered summary over it.

`constraint_provenance`:
: OPTIONAL. An array attributing bounds in the Authority Set to the
  authority that imposed them ({{constraint-provenance}}). Each entry
  has:

  `applies_to`:
  : REQUIRED. An object identifying the bound, by the Authority Set
    entry's `resource` and the `constraint` key or `action` it concerns.

  `source`:
  : REQUIRED. A string naming the imposing authority. Recommended,
    non-exhaustive values are `subject`, `delegator`, `platform`,
    `regulatory`, and `judicial`; the value is descriptive and a
    deployment MAY use another.

  `source_uri`:
  : OPTIONAL. A string. A URI identifying the imposing instrument or
    policy, including a URN for a non-dereferenceable instrument such as
    `urn:court:order:2026-55`.

`delegation_summary`:
: REQUIRED when the Authority Set permits delegation. An object
  describing who may receive delegated authority, maximum depth, and
  whether child Missions or further delegation are permitted.

`runtime_summary`:
: OPTIONAL. An object describing runtime enforcement expectations shown
  to the Approver, such as per-action checks, status freshness, audit
  evidence, or human-review steps.

`subject`:
: REQUIRED when the Approver is not the Subject. The rendered
  identification of the Subject on whose behalf authority is granted.

`approver`:
: REQUIRED. The rendered identity of the Approver.

`requesting_client`:
: REQUIRED. The rendered identity of the client or agent that requested
  the Mission and will wield the granted authority. It is the party the
  Approver most needs to identify to resist consent phishing, so it is
  committed by `consent_rendering_hash` and rendered for consent.

`shaping_evidence_hash`:
: OPTIONAL. A string. Present when the client supplied the
  `mission_shaping_evidence_hash` parameter
  ({{shaping-evidence-hash-parameter}}) or the deployment otherwise
  holds the hash: the envelope anchor, with `typ`
  `mission-shaping-evidence`, over the Shaping Evidence object, as
  Shaping defines it ({{I-D.draft-mcguinness-mission-shaping}},
  Section "Integrity and the Evidence Hash").

`predecessor`:
: OPTIONAL. A string. The predecessor Mission identifier when this
  disclosure is for an expansion approval
  ({{I-D.draft-mcguinness-oauth-mission-expansion}}).

`display_context`:
: REQUIRED. An object containing presentation context, including at
  least `channel` (for example, `web`, `device`, `api`, or
  `admin_console`) and `rendered_at`.

`approver_actions`:
: REQUIRED when a high-risk condition is present, carrying the
  acknowledgment actions {{material-notices}} requires; OPTIONAL
  otherwise. An array describing explicit approver interactions
  required by policy, such as checking a high-risk notice or
  confirming an expansion delta.

A Consent Disclosure object MUST NOT omit material authority. If the
Authority Set includes any of the following, the disclosure MUST
include a material notice or a rendered authority summary entry
covering that fact:

- delegation;
- external commitments;
- irreversible actions;
- privileged administration;
- cross-domain authority; or
- consumption bounds.

## Constraint Provenance {#constraint-provenance}

`constraint_provenance` attributes each bound in the Authority Set to
the authority that imposed it, so the Approver and a later auditor see
not just a bound but whose rule it is: a delegator ceiling and a court
order read differently when one fails.

`constraint_provenance` is disclosure and audit material: it is rendered
for consent and committed by `consent_rendering_hash`
({{consent-rendering-hash}}), but it grants no authority, is not carried
on any token, and is not enforced. It is the consent-layer home for
constraint authorship; the Authority Set itself
({{I-D.draft-mcguinness-oauth-mission}}) carries only the bound, not its
author.

~~~ json
[
  { "applies_to": { "resource": "https://erp.example.com",
      "constraint": "max_amount" },
    "source": "delegator",
    "source_uri": "https://corp.example/policy/spend" },
  { "applies_to": { "resource": "https://erp.example.com",
      "action": "journal-entries.write" },
    "source": "judicial", "source_uri": "urn:court:order:2026-55" }
]
~~~

## Material Notice Requirements {#material-notices}

A material notice SHOULD be included for each of these conditions when
present in the proposed Authority Set or Mission context; a high-risk
class below requires one:

- delegation to another actor or child Mission;
- authority that crosses an organizational or issuer boundary;
- irreversible action;
- external commitment;
- privileged administration;
- broad, bulk, export-like, or privacy-sensitive read;
- consumption bounds that can be exhausted by the agent;
- Mission expansion that widens authority;
- authority that can affect a party other than the Subject or
  Approver; and
- runtime enforcement gaps disclosed by the deployment.

Each notice MUST identify the Authority Set entry or entries it
describes. A generic warning that "this may be risky" is not sufficient
for this profile.

Four conditions are the high-risk notice classes:

- irreversible action;
- external commitment;
- privileged administration; and
- a consumption bound.

For each high-risk condition present, the disclosure MUST include its
material notice, and `approver_actions` ({{consent-disclosure}}) MUST
carry an explicit acknowledgment action identifying that notice. The
acknowledgment follows the condition, so omitting the notice does not
remove it. The Mission Issuer MUST NOT record an `approved` decision
until the Approver has completed every high-risk acknowledgment, and
SHOULD NOT record one unless the Approver completed every other
acknowledgment the disclosure carries. An incomplete acknowledgment
never prevents recording a `declined` or `narrowed` decision. Where
the rendered disclosure carries acknowledgment actions, the Mission
Issuer MUST record each completion in the evidence's
`acknowledgments` member ({{consent-evidence}}), so completion is
auditable and not only the commitment.

These duties apply at the human approval events this profile binds,
the approval of a standing consent included ({{binding-to-mission}}).
A Mission instance activated by policy under a standing consent has
no disclosure, and so no acknowledgment, of its own.

The acknowledgment is per notice: the disclosure commits the
acknowledgment actions it carries, and a single blanket confirmation
does not satisfy it. The same classes key the minimum
approval-authentication strength the issuance profile's deployment
floor sets ({{I-D.draft-mcguinness-oauth-mission}}).

## Intent Translation {#intent-translation}

Coverage says what a disclosure contains. It does not stop a deployment
from presenting the Authority Set as serialized structure that trains
the Approver to stop reading, and a trained Approver rubber-stamps (the
consent-fatigue residual,
{{I-D.draft-mcguinness-mission-security-model}}). This section sets the
floor for translating committed authority into language.

- The rendered forms the `authority_summary` elements carry MUST be
  natural-language statements, in the disclosure's `locale`, of what
  the agent may do: each action as a statement, each constraint and
  consumption bound as the bound on that statement ("may not exceed
  500 USD in total"), and each delegation right as who may receive
  authority and how far. A raw key and value is not a rendered form.
- A serialized Authority Set (JSON, token claims) MUST NOT be the
  primary rendering. A deployment MAY offer one as a detail layer
  ({{layered-rendering}}).
- A Common Constraint ({{I-D.draft-mcguinness-oauth-mission-resource-access}}) has
  registered semantics, and its rendered form MUST state them. A
  constraint key the template cannot translate MUST be rendered and
  identified as untranslated, never omitted: an Approver shown an
  untranslated bound can decline; one shown nothing cannot.
- Where a capability source supplies a human-readable label for a
  resource or action, the rendering SHOULD pair the label with the
  identifier. The identifier is authoritative; a label that
  contradicts its identifier is rendering confusion
  ({{rendering-confusion}}).
- Translation does not soften what the issuance profile's rendering
  rules fix: an action family is rendered as the breadth it is, and
  client-supplied text is rendered inert
  ({{I-D.draft-mcguinness-oauth-mission}}).

The floor is template-testable: the template testing of
{{template-downgrade}} SHOULD include fixtures proving the template
translates every Common Constraint key and material-notice class the
deployment uses.

## Layered Rendering {#layered-rendering}

A deployment MAY render the disclosure summary-first, with detail
behind further interaction, provided that:

- the committed Consent Disclosure object retains the full coverage of
  {{consent-disclosure}}; layering removes nothing from the object;
- every material notice, and any acknowledgment it carries
  ({{material-notices}}), surfaces in the first layer; and
- the full rendering of `authority_summary` is one interaction away,
  and the first layer states that it is available.

`consent_rendering_hash` ({{consent-rendering-hash}}) commits the
disclosure object, not a layer, so layering changes presentation, not
evidence.

A short task can legitimately have a large or varied Authority Set:
an erasure request whose proposal or configured lookup
({{I-D.draft-mcguinness-oauth-mission}}, Section "Derivation Modes")
yields dozens of delete entries across resources. The first layer can
then summarize every resource, action, and bound; a summary is a view
of the set, never a substitute for it. Two further non-normative
practices can help make the set reviewable:

- **Group** entries by resource and action, keeping visible an entry
  whose constraints, such as its resource range or consumption bound,
  differ materially from the rest of its group.
- **Split rather than approve** when the set is too large or varied
  for one decision ({{I-D.draft-mcguinness-mission-architecture}},
  Section "Mission Granularity").

## Disclosure Interrogation {#interrogation}

A faithful disclosure answers what the Mission may do. The question an
Approver weighs is often why: why does a support-ticket task need write
access to a finance folder? An Approver who cannot ask guesses, and a
guessing Approver decides on the wrong fact.

A deployment SHOULD let the Approver interrogate the disclosure before
deciding: for any `authority_summary` entry, constraint, or material
notice, request the basis for it. This profile defines no interaction
surface (a per-entry detail, a question form, and a chat all serve); it
defines what may answer and what is recorded.

An answer the consent surface presents in its own voice MUST be drawn
from recorded material: Shaping Evidence for why the task motivated an
entry ({{I-D.draft-mcguinness-mission-shaping}}), constraint provenance
for whose rule a bound is ({{constraint-provenance}}), and identified
deployment policy for bounds the Mission Issuer imposed. Where the
deployment instead relays an answer from the requesting agent (AAuth's
clarification chat is this channel,
{{I-D.draft-mcguinness-mission-aauth}}), the relayed text is
attacker-influenceable: it MUST be rendered inert and visually
distinguished from the deployment's own answers, under the issuance
profile's rendering rules ({{I-D.draft-mcguinness-oauth-mission}}).

An answer grants nothing and amends nothing. It is not part of the
committed disclosure object, and an Approver satisfied by an answer
approves the same committed authority. When interrogation convinces the
Approver the authority is wrong, the path is the existing one: decline
or require narrowing, and approval of different authority is a new
derivation and a new disclosure ({{consent-rendering-hash}}).

When the deployment offers interrogation, the evidence records it: each
question, what it concerned, and what grounded the answer
(`interrogation`, {{consent-evidence}}). Interrogation before a decline
is the record's most valuable case: it preserves which entry the
Approver probed and could not accept.

## Shaping Evidence Hash Parameter {#shaping-evidence-hash-parameter}

A client whose Mission Intent was produced by a Mission Shaper
({{I-D.draft-mcguinness-mission-shaping}}) MAY send the
`mission_shaping_evidence_hash` request parameter in the pushed
authorization request {{RFC9126}} that carries `mission_intent`
({{I-D.draft-mcguinness-oauth-mission}}, Section "Submitting a
Mission Intent"). Its value is the `shaping_evidence_hash` that
Shaping defines
({{I-D.draft-mcguinness-mission-shaping}}, Section "Integrity and the
Evidence Hash"), computed with `iss` set to this AS's issuer
identifier.

The value is a client-supplied audit commitment. It is not verified
provenance, because the AS does not receive the Shaping Evidence and
cannot check the value against it; it is not admission evidence; and
it grants no authority. An AS that implements this document:

1. MUST refuse a value that is not a string in the integrity-anchor
   encoding ({{I-D.draft-mcguinness-oauth-mission}}, Section
   "Integrity Anchors") with the `invalid_request` error code
   ({{Section 2.3 of RFC9126}});
2. MUST record the value unchanged as the `shaping_evidence_hash`
   member of the Consent Disclosure object ({{consent-disclosure}}),
   where `consent_rendering_hash` commits it
   ({{consent-rendering-hash}});
3. MUST NOT use the value as input to admission, derivation, or the
   approval decision; and
4. MUST ignore the parameter on the front-channel authorization
   request that redeems the `request_uri`, as the issuance profile
   requires for `mission_intent`.

An AS that does not implement this document ignores the parameter, as
{{Section 3.1 of RFC6749}} requires for an unrecognized request
parameter, so a client can send it without first discovering support.

# The Consent Rendering Hash {#consent-rendering-hash}

`consent_rendering_hash` is the integrity-anchor encoded form of the
SHA-256 {{RFC6234}} of the JCS {{RFC8785}} canonical bytes of this
envelope:

~~~
{
  "typ": "mission-consent-disclosure",
  "iss": <mission.issuer>,
  "value": <Consent Disclosure object>
}
~~~

The value uses the same integrity-anchor encoding the issuance profile
{{I-D.draft-mcguinness-oauth-mission}} defines for `intent_hash` and
`authority_hash`: a hash-name prefix and the base64url digest, for
example `sha-256:...`. This document imports the issuance profile's
commitment mechanisms normatively, including the algorithm-agility
and unrecognized-prefix rules: `consent_rendering_hash` and
`submission_provenance_hash` are envelope anchors, and
`rendering_template_digest` is a raw-octet digest over the disclosure template's
content bytes.

The hash commits the disclosure object, not pixels or browser state. A
deployment MAY additionally retain screenshots or UI telemetry, but the
interoperable commitment is the structured disclosure object. A worked
disclosure and computed vector are provided in {{disclosure-vector}}.

So that the committed object can be related to what a human would see,
the rendering SHOULD be a deterministic function of the disclosure
object and its `template_id`, `template_version`, `rendering_template_digest`, and
`locale`, so an auditor can re-render the recorded disclosure into the
form the Approver should have been shown. A deployment that makes this
guarantee normative claims Rung 1 ({{experimental-rungs}}), which
fixes the concrete requirements and states what determinism narrows
and what it leaves open.

A Mission Issuer claiming this profile MUST record
`consent_rendering_hash` on the Mission record. When the Mission claim
is extended to carry the value, it MUST carry the same prefixed
integrity-anchor form. Consumers MUST treat the value as audit data
only. It MUST NOT grant or widen authority.

The Consent Disclosure object MUST be constructed after Authority Set
derivation and before approval. If any disclosure input changes after
the disclosure is constructed and before the decision (the Mission
Intent, the authority proposal, the Authority
Set, the verified submission provenance, the locale, the template, or
the material notices), the Mission
Issuer MUST discard the disclosure and construct a new one. It
MUST NOT reuse the prior `consent_rendering_hash`; the issuance
profile's rule recomputing the integrity anchors over the changed
context applies alongside
({{I-D.draft-mcguinness-oauth-mission}}). Re-verifying the
submission's evidence records a new `verified_at`, which
`submission_provenance_hash` commits, so a re-verification between
construction and decision renews the disclosure even when the
verified facts are unchanged. Rung 1 determinism
({{experimental-rungs}}) applies per presentation modality: the same
inputs produce the same rendered form within a given modality, not
across modalities.

# Rendering Assurance {#rendering-assurance}

The commitment of {{consent-rendering-hash}} records what disclosure the
authorization server says it rendered; it cannot by itself prove what a
human perceived. This is the what-you-see-is-what-you-sign problem. This
profile does not close it with a server-side commitment, which is
impossible, but defines a ladder a deployment climbs as far as its
threat model requires. Each rung shrinks the trusted rendering base; to
claim a rung a deployment satisfies it and records the corresponding
evidence. The rungs are cumulative: claiming a rung requires satisfying
the rungs below it, so a Rung 3 confirmation is over a disclosure that
is also deterministically renderable (Rung 1) and an auditor can
re-render exactly what the confirmation signed.

Rung 0, Recorded disclosure:
: The baseline of {{consent-rendering-hash}}: the structured disclosure
  is committed and bound to the Mission anchors. Proves the AS recorded
  this disclosure for this authority; proves nothing about what was
  shown.

Rung 0 is the conforming floor of this profile ({{conformance}}).
Every rung above it is optional and defined in {{experimental-rungs}},
so the ladder above the floor is one block a deployment opts into:
deterministic template rendering (Rung 1), an attested renderer
(Rung 2), the Approver's own authenticator (Rung 3), and out-of-band
execution-time confirmation (Rung 4). Each rung above Rung 0 is a
named optional claim, and Rungs 2 through 4 are additionally
**experimental**, each importing a trust infrastructure (platform or
TEE attestation; transaction-confirming authenticators) this profile
cannot supply.

No rung proves the Approver perceived or understood the disclosure; a
compromised authenticator or trusted execution environment, or an
Approver who confirms without reading, remains outside reach, as for any
electronic-signature scheme. What the ladder provides is a verifiable,
bounded reduction of the rendering trust base.

# Consent Evidence Object {#consent-evidence}

A Consent Evidence object has these members:

`evidence_id`:
: REQUIRED. A string. Unique evidence identifier.

`mission`:
: REQUIRED. An object binding the evidence to what was approved. Its
  shape depends on `decision`, because a Mission exists only after an
  approval ({{I-D.draft-mcguinness-oauth-mission}}):

  - When `decision` is `approved`, it contains `id`, `issuer`,
    `intent_hash`, `authority_hash`, `consent_rendering_hash`,
    `proposal_hash` when the Mission records an authority proposal,
    and, where the deployment computes it, `approval_context_commitment`
    ({{I-D.draft-mcguinness-mission-approval-governance}}): OPTIONAL,
    a string, the commitment over the created Mission's immutable
    creation facts, carried so this object and another authenticated
    artifact disclosing the same commitment match to one approval
    transaction.
  - When `decision` is `declined`, no Mission was created
    ({{declined-events}}), so there is no `id`. It instead contains
    `issuer`, the `consent_rendering_hash` of the disclosure the
    Approver declined, and the `intent_hash` and `authority_hash` (with
    `proposal_hash` where present) the disclosure
    corresponded to, matching the disclosure object's `source_hashes`
    ({{consent-disclosure}}). It MUST NOT contain `id`.
  - When `decision` is `narrowed`, the review required a narrowing
    revision and no Mission was created ({{revision-events}}). Like a
    decline, it contains `issuer`, the reviewed disclosure's
    `consent_rendering_hash`, and its `intent_hash` and `authority_hash`
    (with `proposal_hash` where present), matching that disclosure's
    `source_hashes`, and MUST NOT contain `id`.

  `approval_context_commitment` appears on the `approved` branch
  only. A `declined` or `narrowed` descriptor MUST NOT contain it:
  no Mission was created, so the Mission creation facts it commits do
  not exist, exactly the reason both branches also lack `id`.

  This descriptor follows the evidence-descriptor convention of the
  issuance profile ({{I-D.draft-mcguinness-oauth-mission}}): it is the
  `mission` claim shape (`id` and `issuer`) extended with the
  collision-resistantly named audit members `authority_hash`,
  reintroduced here as this document's own audit anchor since a
  Consent Evidence object is retained and correlated independently of
  any token, `intent_hash`, `consent_rendering_hash`, and, where
  present, `proposal_hash` and `approval_context_commitment`, and it
  is not authority-bearing on its own.

`approver`:
: REQUIRED. An object identifying the authenticated Approver. It MUST
  carry `iss` and `sub`, per the Mission record's
  `approval_basis.consent_principal`
  ({{I-D.draft-mcguinness-oauth-mission}}), so binding checks and record
  correlation are mechanical.

`subject`:
: REQUIRED when different from the Approver. An object identifying the
  Subject.

`client`:
: OPTIONAL. An object identifying the client or agent requesting the
  Mission. The AS MUST record it when it possesses the value at the
  approval event.

`authentication_context`:
: OPTIONAL. An object recording the `acr`, `amr`, and authentication
  time used for the approval event. The AS MUST record each of these
  values it possesses at the approval event.

`disclosure`:
: REQUIRED. The Consent Disclosure object, or a durable reference to it
  ({{minimization}}) paired with the `consent_rendering_hash` it verifies
  against. That paired value MUST equal `mission.consent_rendering_hash`.

`co_approvals`:
: OPTIONAL. An array of evidence descriptors, one per co-approver, each
  carrying the co-approver's `iss` and `sub`, its `decision`, and its
  timestamp, all under the same `consent_rendering_hash`. This is an
  additive hook; the issuance profile records one accountable Approver
  ({{I-D.draft-mcguinness-oauth-mission}}) and that model is unchanged.
  Where an Approval Governance Record is recorded
  ({{I-D.draft-mcguinness-mission-approval-governance}}), that record
  is authoritative for approval-governance facts and this member is a
  deliberately partial presentation of it: each entry MUST correspond
  to one of the record's `human` assertions under the mapping that
  document fixes (its consent evidence relationship), presenting
  principals, decisions, and times only, never the policy, the
  evaluation, or per-assertion provenance.

`approval_authority`:
: OPTIONAL. A reference identifying the standing policy or delegation the
  Approver acted under. An additive hook that does not change the single
  accountable Approver ({{I-D.draft-mcguinness-oauth-mission}}). Where
  an Approval Governance Record is recorded, this member, when
  present, MUST equal its `approval_policy.id`.

`approval_governance_digest`:
: OPTIONAL. A string. The Approval Governance Record's record digest
  ({{I-D.draft-mcguinness-mission-approval-governance}}), binding
  this evidence to the authoritative governance record; verified per
  {{integrity}}.

`rendering_attestation`:
: OPTIONAL and experimental. An object. Evidence that an attested,
  identified rendering
  component produced the rendering shown to the Approver (Rung 2,
  {{experimental-rungs}}). Its members are deployment-defined and
  identify the attested component and its attestation; this profile
  fixes the role, not the attestation format.

`rendering_confirmation`:
: OPTIONAL and experimental. An object. A confirmation produced by the
  Approver's authenticator at approval (Rung 3,
  {{experimental-rungs}}). To bind the trust to the Approver rather
  than the authorization server:

  - it MUST sign the `consent_rendering_hash` together with a
    per-approval value (the `evidence_id`, or a nonce echoed in
    `authentication_context`), so a captured confirmation cannot be
    replayed into another record; and
  - it MUST carry or reference an authenticator credential that the
    verifier can confirm is bound to the recorded `approver`.

  This profile fixes what is signed and bound, not the authenticator
  protocol. A deployment SHOULD include it for a high-risk
  material-notice class ({{material-notices}}). Verification of a
  present confirmation, and the treatment of one that fails, is step 7
  of {{integrity}}.

`approved_at`:
: REQUIRED when `decision` is `approved`. An RFC 3339 {{RFC3339}}
  timestamp.

`declined_at`:
: REQUIRED when `decision` is `declined`. An RFC 3339 timestamp.

`narrowed_at`:
: REQUIRED when `decision` is `narrowed`. An RFC 3339 timestamp.

`decision`:
: REQUIRED. One of `approved`, `declined`, or `narrowed`. `narrowed`
  records a revision-required outcome ({{revision-events}}).

`decline_reason`:
: OPTIONAL. A string. Present when `decision` is `declined` and the
  deployment records a reason.

`acknowledgments`:
: REQUIRED when `decision` is `approved` and the rendered disclosure
  carried acknowledgment actions ({{material-notices}}). An array with
  one entry per acknowledgment the
  Approver completed, each identifying the acknowledged notice by its
  `condition` and the Authority Set entry it applies to, and carrying an
  RFC 3339 {{RFC3339}} completion timestamp. It makes per-notice
  acknowledgment auditable in the evidence itself, not only
  through the committed disclosure.

`interrogation`:
: OPTIONAL. An array recording the Approver's pre-decision questions at
  the consent surface ({{interrogation}}), in the order asked. Each
  entry carries `question`, the question as asked or selected;
  `applies_to`, the Authority Set entry, constraint, or notice it
  concerned, when one was identified; and `answer_source`, one of
  `shaping_evidence`, `constraint_provenance`, `policy`, or `agent`.
  When `answer_source` is `agent`, the entry MUST also carry `answer`,
  the relayed text as rendered, which is committed nowhere else. For
  the other sources the grounding material is already recorded, and
  the entry SHOULD reference it.

`refused_dimensions`:
: REQUIRED when `decision` is `narrowed`. An object identifying the
  dimensions the review refused. It carries one or both of:

  - `rejected_scope`, a string of space-delimited scope tokens naming
    the refused scope; and
  - `rejected_authorization_details`, an array of
    authorization-details-shaped subtrees the re-derived Authority Set
    excludes or narrows, each naming a `type` and the members within
    it that do not survive re-derivation unchanged.

  These are the shapes the experimental approval-revision profile
  signals on its revision-required response
  ({{I-D.draft-mcguinness-oauth-mission-approval-revision}}), recorded
  here as the review named them.

`predecessor_intent_hashes`:
: OPTIONAL. An array of `intent_hash` values committing the revision
  chain that preceded this decision. Carried on the final evidence for
  an approval reached through one or more `narrowed` outcomes.

`approval_policy_version`:
: OPTIONAL. A string. The approval policy version in effect at the
  approval event; where an Approval Governance Record is recorded, it
  MUST equal that record's `approval_policy.version`
  ({{I-D.draft-mcguinness-mission-approval-governance}}). Distinct
  from the Mission record's `policy_version`, which names the
  derivation policy ({{I-D.draft-mcguinness-oauth-mission}}). The AS
  MUST record it when it possesses the value.

`sequence`:
: REQUIRED. An integer. A monotonic sequence value sufficient to
  reconstruct evidence order. A deployment MAY scope it per Mission
  Issuer, per Mission, or per audit scope, provided it is monotonic
  within the scope it chooses.

`evidence_envelope`:
: REQUIRED when retained as a portable record. An object carrying
  `format` and `value`. This document defines `jws-compact`, a JWS
  Compact Serialization {{RFC7515}} over the JCS canonical bytes of the
  Consent Evidence object with `evidence_envelope` removed. The
  protected-header requirements and the verification path are defined
  in {{integrity}}.

Example, over the worked disclosure of {{disclosure-vector}}. The
Mission's record carries the same `consent_rendering_hash`, which this
profile adds to the record of the family's shared Q3 reconciliation
example:

~~~ json
{
  "evidence_id": "cns_7rP2kL9mQ4",
  "mission": {
    "id": "msn_8RfX2Lqv9TqMv4z7sA2bN1k0YpEdHc9-",
    "issuer": "https://as.example.com",
    "intent_hash":
      "sha-256:6T-7s_f-mNW9UpfrrZh3r0HRJmU4My_EsNAf1C1U4r0",
    "authority_hash":
      "sha-256:hjXlwWBY64-RPs1Z-E_gbyklNcViI5c9jiyMbE4KvFM",
    "proposal_hash":
      "sha-256:p-s-EzdNQTn6RoPHXESkwVtGdk8yL1PxryNyMwroKGo",
    "consent_rendering_hash":
      "sha-256:kHPpUawkce_AwSRymc1Ap78i2F2R4rfLv9-kw8X-l24"
  },
  "approver": {
    "iss": "https://idp.example.com",
    "sub": "user_3p2q8mN1a0kV7tR"
  },
  "client": {
    "client_id": "s6BhdRkqt3"
  },
  "authentication_context": {
    "acr": "urn:example:acr:phishing-resistant",
    "amr": ["pwd", "hwk"],
    "auth_time": "2026-11-02T07:59:00Z"
  },
  "approved_at": "2026-11-02T08:00:00Z",
  "decision": "approved",
  "acknowledgments": [
    { "condition": "irreversible_action",
      "applies_to": { "resource": "https://erp.example.com",
        "action": "journal-entries.write" },
      "acknowledged_at": "2026-11-02T07:59:50Z" }
  ],
  "approval_policy_version": "approval-policy:v12",
  "sequence": 88127,
  "disclosure": {
    "uri": "https://as.example.com/consent-evidence/disc_4pQ9z",
    "consent_rendering_hash":
      "sha-256:kHPpUawkce_AwSRymc1Ap78i2F2R4rfLv9-kw8X-l24"
  },
  "evidence_envelope": {
    "format": "jws-compact",
    "value": "eyJhbGciOiJFUzI1NiIsImtpZCI6ImNvbnNlbnQt..."
  }
}
~~~

The decoded protected header of the `evidence_envelope` value:

~~~ json
{
  "alg": "ES256",
  "kid": "consent-evidence-2026",
  "typ": "mission-consent-evidence+jws"
}
~~~

## Integrity and Verification {#integrity}

When `evidence_envelope.format` is `jws-compact`, the protected header
MUST carry a `typ` of `mission-consent-evidence+jws` and a `kid` that
resolves in the Mission Issuer's published key material (its `jwks_uri`),
identifying a signing key controlled by the Mission Issuer or an evidence
service authorized by the Mission Issuer. The `typ` names the secured
representation, the JWS itself rather than its payload: its value is
the `application/mission-consent-evidence+jws` media type ({{iana}})
with the `application/` prefix omitted ({{RFC7515}}, Section 4.1.9),
while the payload's
identifier stays `application/mission-consent-evidence+json`, the value
the audit profile's evidence-type table and its
`payload-preimage-content-type` carry
({{I-D.draft-mcguinness-mission-audit}}). Exact validation of the
protected `typ`, together with the profile-specific JWS validation
rules below, supplies a substitution defense analogous to
{{RFC8725}}, Sections 3.11 and 3.12; this object is not a JWT and
inherits no other JWT BCP requirement. A verifier:

1. removes `evidence_envelope`;
2. canonicalizes the remaining Consent Evidence object with JCS;
3. checks the protected header `typ` is `mission-consent-evidence+jws`
   and resolves the `kid` in the Mission Issuer's `jwks_uri`;
4. verifies the JWS payload against those bytes;
5. verifies the signing key against the Mission Issuer's published key
   material or configured trust anchors; and
6. when `decision` is `approved`, verifies that the Mission anchors in
   `mission`, `consent_rendering_hash` among them, match the Mission
   record being audited. When `decision` is `declined` or `narrowed`
   there is no Mission record ({{declined-events}},
   {{revision-events}}); the verifier instead confirms the `mission`
   descriptor carries `issuer`, `consent_rendering_hash`, and the two
   `source_hashes` anchors, and no `id`; and
7. when `rendering_confirmation` is present
   ({{experimental-rungs}}), verifies it against the recorded
   `approver`'s authenticator and over the `consent_rendering_hash`
   bound to the per-approval value, and treats a confirmation that does
   not verify, or whose authenticator is not bound to the recorded
   `approver`, as an integrity failure; and
8. when `approval_governance_digest` is present, retrieves the
   Approval Governance Record it names, verifies its envelope and
   Mission binding per that document
   ({{I-D.draft-mcguinness-mission-approval-governance}}), recomputes
   the record digest, and compares it to the member: a mismatch is an
   integrity failure of this evidence, while a record unavailable
   within its retention obligation is an audit failure of the
   deployment, not an integrity failure of the evidence; and
9. when `rendering_attestation` is present ({{experimental-rungs}}),
   validates the attested component identity and its attestation against
   the verifier's configured trust anchors, and treats an attestation it
   cannot validate as unverified (the evidence then asserts no rung above
   the one the verifier can check, not an integrity failure of the
   record).

The absence of `rendering_confirmation` or `rendering_attestation` is
not a failure; it means the evidence asserts no rung above the rendering
the AS recorded.

Steps 1 through 6 do not require retrieving the Consent Disclosure
object. Neither does the reference check: when `disclosure` is a
durable reference ({{minimization}}), a verifier MUST compare its paired
`consent_rendering_hash` with `mission.consent_rendering_hash` and treat
unequal values as an integrity failure of the evidence record.
Reconstructing the disclosure is a separate step that depends on retrieval: when the
disclosure object is inlined, a verifier recomputes
`consent_rendering_hash` over it and compares it with the `mission`
descriptor's value; when it is carried by reference ({{minimization}}),
the verifier retrieves it and verifies it against that value.

A verifier MUST NOT treat a disclosure that is merely unretrievable as
an integrity failure of the evidence record; failure to retrieve a
referenced disclosure within the retention window is an audit failure
({{audit}}), not a signature or anchor failure.

Evidence whose envelope format is unsupported MUST be rejected rather
than accepted without verification.

# Binding to Mission Approval {#binding-to-mission}

At a human approval event ({{I-D.draft-mcguinness-oauth-mission}}), a
Consent-Evidence-capable Mission Issuer MUST:

1. derive the Authority Set and compute `intent_hash`,
   `authority_hash`, and, where an authority proposal was submitted,
   `proposal_hash` under {{I-D.draft-mcguinness-oauth-mission}};
2. construct the Consent Disclosure object from that exact Authority
   Set and Mission Intent;
3. compute `consent_rendering_hash`;
4. render the disclosure to the Approver;
5. record Consent Evidence for the decision (`approved`, `declined`, or
   `narrowed`); and
6. when approved, bind the Mission record to the
   `consent_rendering_hash`.

For expansion approvals, the disclosure requirements of
{{expansion-disclosure}} apply.

## Declined Approval Events {#declined-events}

Declined approval events are security-relevant. A deployment claiming
this profile MUST record Consent Evidence when an Approver declines a
Mission or expansion request. The evidence MAY omit sensitive
free-form decline text. It MUST record the disclosure commitment,
decision, Approver, time, and policy version when known.

Declined evidence MUST NOT create a Mission, Mission claim, token, or
authority. It exists to prevent silent retry, coercion, and rendering
confusion from being invisible to audit.

## Revision-Required Events {#revision-events}

A revision-required outcome, in which the review can approve only a
narrowed version and invites a narrowing revision under the
experimental approval-revision profile
({{I-D.draft-mcguinness-oauth-mission-approval-revision}}), is recorded
as Consent Evidence with `decision` of `narrowed`. The evidence carries
the reviewed disclosure's `consent_rendering_hash` and the
`refused_dimensions` the review named.

Like a decline, `narrowed` evidence MUST NOT create a Mission, Mission
claim, token, or authority: no Mission exists until an approval
commits one.

When the revision chain resolves to an approval, the final `approved`
evidence MAY carry `predecessor_intent_hashes` committing the chain of
reviewed proposals that preceded it.

## Expansion and Delta Disclosure {#expansion-disclosure}

When the approval event is for Mission Expansion, the Consent
Disclosure object MUST identify the predecessor Mission and SHOULD
distinguish:

- authority retained from the predecessor;
- authority newly added;
- authority removed or narrowed;
- changes to Mission expiry; and
- changes to delegation or child-Mission rights.

An expansion disclosure that renders only the final Authority Set
without the delta fails to show the Approver what is being widened,
which is what this recommendation exists to prevent; the disclosure
it did render remains committed and reconstructible under the floor
({{conformance}}).

# Audit Reconstruction {#audit}

A deployment claiming this profile MUST retain enough information for
an authorized auditor to reconstruct:

- the Mission Intent and Authority Set approved;
- the Consent Disclosure object;
- the template, template version, and locale;
- the material notices presented;
- the Approver, Subject, and approval authentication context; and
- the integrity path from Consent Evidence to the Mission record.

Retention MUST last at least as long as the Mission's audit horizon,
the term the issuance profile defines
({{I-D.draft-mcguinness-oauth-mission}}). Declined and narrowed events
create no Mission ({{declined-events}}, {{revision-events}}) and so have
no Mission audit horizon; a deployment MUST retain their evidence for a
deployment-declared window.

Entries discharged under the Entry Discharge companion's completion
machinery ({{I-D.draft-mcguinness-oauth-mission-discharge}}) disappear
from status surfaces while `authority_hash` still commits them, so an
auditor reconciling the recorded approval surface against
later-enforced authority consults discharge state.

## Minimization and Redaction {#minimization}

The portable Consent Evidence object MAY carry a durable reference to
the full Consent Disclosure object rather than the object itself. A
durable reference is an absolute HTTPS URI paired with the
`consent_rendering_hash` the retrieved disclosure MUST verify against.
The minimal retrieval profile is an authenticated HTTPS GET that returns
the disclosure as `application/mission-consent-disclosure+json`; the
authorization it requires is deployment-defined.

A verifier with authorization MUST be able to retrieve or reconstruct
the disclosure for the retention period. It MUST verify the retrieved
object against `consent_rendering_hash`. Non-retrievability within the
retention window is an audit failure ({{audit}}) within deployment
agreement, not an integrity failure of the evidence record
({{integrity}}).

Free-form task text and approver comments SHOULD be redacted or stored
by reference when not required for ordinary audit.

# Conformance {#conformance}

The conforming floor is Rung 0 ({{rendering-assurance}}): what was
shown is committed, bound to the Mission anchors, signed, and
reconstructible. A conforming Consent-Evidence-capable Mission Issuer
MUST:

- construct a Consent Disclosure object, with the required members of
  {{consent-disclosure}}, for each human approval, including one whose
  consented object is not a Mission;
- render within the translation floor ({{intent-translation}});
- compute `consent_rendering_hash` ({{consent-rendering-hash}});
- record Consent Evidence for approval and decline decisions, and for
  narrowed decisions where the deployment supports approval revision
  ({{I-D.draft-mcguinness-oauth-mission-approval-revision}});
- bind approved Mission records to `consent_rendering_hash`;
- meet the high-risk notice and acknowledgment requirements of
  {{material-notices}};
- record the interrogation it offers ({{interrogation}});
- process a client-supplied `mission_shaping_evidence_hash` as
  {{shaping-evidence-hash-parameter}} specifies; and
- retain evidence for audit reconstruction ({{audit}}).

Beyond that floor, a conforming Mission Issuer:

- SHOULD include a material notice for each further condition of
  {{material-notices}} present;
- SHOULD gate `approved` on acknowledgments beyond the high-risk
  classes; and
- SHOULD render expansion approvals as a delta
  ({{expansion-disclosure}}).

Each rung above Rung 0 is a named optional claim
({{experimental-rungs}}), made only when its requirements are
satisfied and its evidence recorded.

A conforming verifier of Consent Evidence MUST implement the checks in
{{integrity}}. It MUST treat failure to retrieve a referenced
disclosure during the retention window as an audit failure.

# Security Considerations {#security-considerations}

## Rendering Confusion {#rendering-confusion}

The primary threat is rendering confusion: the Approver sees one thing
while the Mission records another. This profile mitigates that by
committing a structured disclosure object to the same Mission anchors
used for authority, so a disclosure that understates the Authority Set
is detectable in audit.

It does not eliminate the threat: the limits of a server-side
commitment, and the degrees by which the optional rungs reduce the
rendering trust base, are stated with the ladder
({{rendering-assurance}}, {{experimental-rungs}}). A deployment that
needs assurance that the Approver's authenticator confirmed a specific
disclosure commitment SHOULD evaluate Rung 3 for its high-risk
classes.

## Template Downgrade {#template-downgrade}

An attacker could use an outdated or less explicit template. The
Consent Disclosure object includes `template_id` and
`template_version`; deployments SHOULD reject templates not approved
for the action classes being authorized.

## Evidence Does Not Grant Authority

Consent Evidence proves what was recorded as shown and decided. It MUST
NOT be accepted as a token, grant, or substitute for the Mission's
`authority_hash`.

## Decline Suppression {#decline-suppression}

An attacker could repeatedly reshape and resubmit a declined Mission to
obtain approval through fatigue. Recording declined events lets
deployments detect repeated attempts against the same task, requester,
or Authority Set.

## Interrogation as a Persuasion Surface

Disclosure Interrogation ({{interrogation}}) lets the Approver ask why;
the same channel lets a compromised agent argue. An injected agent that
authored a hostile goal can author the reassuring answers the goal
provokes. The grounding rule of {{interrogation}} is the mitigation:
the consent surface's own voice speaks only from recorded material,
relayed agent text is rendered inert and visibly the agent's, and the
recorded `interrogation` entries expose a persuasion pattern to the
same audit that {{decline-suppression}} gives repeated resubmission.

## Incomplete Material Notices

If material notices omit high-risk authority, the Approver's consent
may not be meaningful. Deployments SHOULD test disclosure templates
against Authority Set fixtures and reject templates that cannot render
all material notice classes.

# Privacy Considerations {#privacy-considerations}

Consent Evidence can contain sensitive task descriptions, business
context, approver identity, subject identity, and high-risk authority
details. Deployments SHOULD protect it at least as strongly as Mission
records and runtime evidence. Where possible, portable records SHOULD
carry hashes or references rather than full rendered text, while still
allowing authorized audit reconstruction. Evidence removed under a
legal basis is erased through the audit profile's erasure record
({{I-D.draft-mcguinness-mission-audit}}), which keeps the removal
itself accountable.

A global `sequence` counter leaks approval volume: a holder of two
evidence records can read the gap between their `sequence` values as the
count of approvals the Mission Issuer processed in between. A deployment
sensitive to that side channel SHOULD scope `sequence` per Mission or
per audit scope rather than use a single global counter.

# IANA Considerations {#iana}

## Media Type Registry

IANA is requested to register three media types per {{RFC6838}}: one
for the Consent Evidence object, a distinct one for the Consent
Disclosure object it may reference ({{minimization}}), and one for
the JWS-secured Consent Evidence representation that the
`evidence_envelope`'s protected `typ` names ({{integrity}}). The
Mission audit profile ({{I-D.draft-mcguinness-mission-audit}})
references the Consent Evidence media type. The third registration
uses the `+jws` structured syntax suffix already registered with
IANA.

### application/mission-consent-evidence+json

- Type name: application
- Subtype name: mission-consent-evidence+json
- Required parameters: none
- Optional parameters: none
- Encoding considerations: binary; JSON encoded in UTF-8
- Security considerations: see {{security-considerations}}
- Interoperability considerations: see this document
- Published specification: this document
- Applications that use this media type: OAuth Mission-Bound consent and
  audit deployments
- Fragment identifier considerations: same as for `application/json`
- Additional information:
  - Deprecated alias names for this type: none
  - Magic number(s): none
  - File extension(s): `.json`
  - Macintosh file type code(s): TEXT
- Person & email address to contact for further information:
  Karl McGuinness <public@karlmcguinness.com>
- Intended usage: COMMON
- Restrictions on usage: none
- Author: IETF
- Change controller: IETF

### application/mission-consent-evidence+jws

- Type name: application
- Subtype name: mission-consent-evidence+jws
- Required parameters: none
- Optional parameters: none
- Encoding considerations: binary; a JWS Compact Serialization
  ({{RFC7515}}, Section 3.1): base64url-encoded values separated by
  period characters
- Security considerations: see {{security-considerations}} and
  {{RFC7515}}, Section 10
- Interoperability considerations: see this document ({{integrity}})
- Published specification: this document
- Applications that use this media type: OAuth Mission-Bound consent and
  audit deployments
- Fragment identifier considerations: N/A
- Additional information:
  - Deprecated alias names for this type: none
  - Magic number(s): none
  - File extension(s): none
  - Macintosh file type code(s): N/A
- Person & email address to contact for further information:
  Karl McGuinness <public@karlmcguinness.com>
- Intended usage: COMMON
- Restrictions on usage: none
- Author: IETF
- Change controller: IETF

### application/mission-consent-disclosure+json

- Type name: application
- Subtype name: mission-consent-disclosure+json
- Required parameters: none
- Optional parameters: none
- Encoding considerations: binary; JSON encoded in UTF-8
- Security considerations: see {{security-considerations}}
- Interoperability considerations: see this document
- Published specification: this document
- Applications that use this media type: OAuth Mission-Bound consent and
  audit deployments
- Fragment identifier considerations: same as for `application/json`
- Additional information:
  - Deprecated alias names for this type: none
  - Magic number(s): none
  - File extension(s): `.json`
  - Macintosh file type code(s): TEXT
- Person & email address to contact for further information:
  Karl McGuinness <public@karlmcguinness.com>
- Intended usage: COMMON
- Restrictions on usage: none
- Author: IETF
- Change controller: IETF

## OAuth Parameters Registry {#oauth-parameters-registration}

This document requests registration of the following in the "OAuth
Parameters" registry:

- Parameter name: `mission_shaping_evidence_hash`
- Parameter usage location: authorization request
- Change controller: IETF
- Specification document(s): this document,
  {{shaping-evidence-hash-parameter}}

PAR {{RFC9126}} carries authorization-request parameters without a
distinct usage location, so the pushed parameter needs no separate
registration.

--- back

# Rendering-Assurance Rungs Above the Floor {#experimental-rungs}

This appendix defines the rungs above the conforming floor of Rung 0
({{rendering-assurance}}). Each is a named optional claim
({{conformance}}). Rung 1 is optional and stable; Rungs 2 through 4
are additionally **experimental**, to adopt for evaluation, not as a
stable interface, because each imports a trust infrastructure this
profile does not supply: platform or trusted-execution-environment
attestation for Rung 2, transaction-confirming authenticators for
Rung 3. The cumulative rule of {{rendering-assurance}} applies: a rung
is claimed only over a disclosure that also satisfies the rungs below
it.

Rung 1, Deterministic rendering:
: An auditor can re-render the intended form, so the open question
  narrows to whether the rendering layer faithfully executed a published
  template. A deployment claiming Rung 1 MUST:

  - render the disclosure as a deterministic function of the disclosure
    object, `template_id`, `template_version`, `rendering_template_digest`, and
    `locale`, so the same inputs produce the same rendered form within a
    presentation modality;
  - commit the template content bytes in `rendering_template_digest`
    ({{consent-disclosure}}); and
  - keep the named template retrievable or reconstructable by an
    authorized auditor for the retention period ({{audit}}).

Rung 2, Attested rendering:
: The Consent Evidence carries a `rendering_attestation`
  ({{consent-evidence}}): evidence that an attested, identified rendering
  component (a first-party AS-hosted consent surface, or a renderer
  attested by the platform or a trusted execution environment) produced
  the rendering. The trusted base shrinks from any rendering layer to an
  attested one.

Rung 3, Approver confirmation:
: The Consent Evidence carries a `rendering_confirmation`
  ({{consent-evidence}}): a signature produced by the Approver's
  authenticator over the `consent_rendering_hash` at approval, binding
  the approval credential itself to the exact committed disclosure. What
  this proves is narrow but real: that the Approver's authenticator was
  invoked over that specific `consent_rendering_hash`, and that the
  confirmation could not be fabricated by the authorization server,
  because it is signed by a credential bound to the Approver. It does
  not by itself prove the authenticator displayed the disclosure, so it
  is what-you-see-is-what-you-sign only when the authenticator also
  renders a value derived from the disclosure. A deployment claiming
  this rung SHOULD apply it to a Mission whose Authority Set carries a
  high-risk material-notice class ({{material-notices}}).

Rung 4, Out-of-band confirmation:
: For the most material actions, confirmation is obtained at execution
  time on a channel the rendering layer does not control, as the
  action-bound approval of the runtime layer
  ({{I-D.draft-mcguinness-mission-runtime}}); a rendering layer
  would then have to compromise two independent paths. That is a
  runtime-layer mechanism recorded as its own evidence; this profile
  records the approval-time rungs above.

At Rung 3 the claim that the Approver's authenticator confirmed a
specific disclosure commitment is verifiable up to trust in that
authenticator, rather than in an arbitrary rendering layer. The
verifier obligations for these rungs
are steps 7 and 9 of {{integrity}}; their absence asserts no rung above
the ones the record satisfies and is never an integrity failure.

# Worked Disclosure and Test Vector {#disclosure-vector}

This non-normative vector lets an implementation verify its
`consent_rendering_hash` computation ({{consent-rendering-hash}}) byte
for byte. The disclosure is the one the evidence example of
{{consent-evidence}} records. It renders the Authority Set of the
family's shared Q3 reconciliation Mission: `invoices.read` on invoices
issued in 2026-Q3, delegable to AI agents, and
`journal-entries.write` bounded by a `max_amount` of 500.00 USD, on
`https://erp.example.com`, approved by `alice`
(`user_3p2q8mN1a0kV7tR`); `source_hashes` carries that Mission's
`intent_hash`, `authority_hash`, and `proposal_hash`. The
`rendering_template_digest` value stands for the deployment's
template commitment and is illustrative.

The Consent Disclosure object:

~~~ json
=============== NOTE: '\' line wrapping per RFC 8792 ===============

{
  "disclosure_id": "disc_4pQ9z",
  "source_hashes": {
    "intent_hash":
      "sha-256:6T-7s_f-mNW9UpfrrZh3r0HRJmU4My_EsNAf1C1U4r0",
    "authority_hash":
      "sha-256:hjXlwWBY64-RPs1Z-E_gbyklNcViI5c9jiyMbE4KvFM",
    "proposal_hash":
      "sha-256:p-s-EzdNQTn6RoPHXESkwVtGdk8yL1PxryNyMwroKGo"
  },
  "template_id": "mission-consent-standard",
  "template_version": "2026-06",
  "rendering_template_digest":
    "sha-256:50S2DpJfcfNGlzi_vzZJNJbJKkknFX65rhWJWLiMyok",
  "locale": "en-US",
  "mission_summary": {
    "goal": "Reconcile Q3 invoices and post adjustments of at most \
      USD 500 per journal entry.",
    "expires_at": "2026-12-31T23:59:59Z",
    "subject_display": "alice (user_3p2q8mN1a0kV7tR)",
    "approver_display": "alice (user_3p2q8mN1a0kV7tR)",
    "authority_source_display":
      "Delegated by alice from her own authority."
  },
  "authority_summary": [
    {
      "resource": "https://erp.example.com",
      "actions": ["invoices.read"],
      "rendered": "The agent can read invoices in the ERP.",
      "constraints": [
        {
          "constraint": "resource_issued_after",
          "value": "2026-07-01T00:00:00Z",
          "rendered":
          "Only invoices issued at or after 2026-07-01T00:00:00Z."
        },
        {
          "constraint": "resource_issued_before",
          "value": "2026-09-30T23:59:59Z",
          "rendered":
          "Only invoices issued at or before 2026-09-30T23:59:59Z."
        }
      ],
      "delegation": {
        "max_depth": 2,
        "allowed_delegates": [{ "sub_profile": "ai_agent" }],
        "rendered":
          "AI agents can receive it, at most two delegations deep."
      },
      "narrowed_from": {
        "actions": ["invoices.*"],
        "rendered":
          "Asked for all invoice actions; only reading is granted."
      }
    },
    {
      "resource": "https://erp.example.com",
      "actions": ["journal-entries.write"],
      "rendered": "The agent can post journal entries in the ERP.",
      "constraints": [
        {
          "constraint": "max_amount",
          "value": { "amount": "500.00", "currency": "USD" },
          "rendered":
          "Each journal entry is capped at 500.00 US dollars (USD)."
        }
      ]
    }
  ],
  "material_notices": [
    {
      "condition": "irreversible_action",
      "applies_to": {
        "resource": "https://erp.example.com",
        "action": "journal-entries.write"
      },
      "statement":
        "Posted journal entries are not automatically reversible."
    },
    {
      "condition": "delegation",
      "applies_to": {
        "resource": "https://erp.example.com",
        "action": "invoices.read"
      },
      "statement":
        "The agent can pass its invoice read access to AI agents."
    }
  ],
  "risk_summary": [
    {
      "dimension": "data_access",
      "statement":
        "The agent can read invoices held in the ERP system."
    },
    {
      "dimension": "spend",
      "statement":
        "The agent can post journal entries of up to 500 US dollars."
    },
    {
      "dimension": "irreversibility",
      "statement":
        "Posted journal entries alter the ledger of record."
    },
    {
      "dimension": "delegation",
      "statement":
        "AI agents acting for the agent can read the same invoices."
    }
  ],
  "constraint_provenance": [
    {
      "applies_to": {
        "resource": "https://erp.example.com",
        "constraint": "max_amount"
      },
      "source": "subject"
    }
  ],
  "delegation_summary": {
    "applies_to": {
      "resource": "https://erp.example.com",
      "action": "invoices.read"
    },
    "delegates": "AI agents",
    "max_depth": 2,
    "further_delegation": true,
    "child_missions": false
  },
  "approver": {
    "iss": "https://idp.example.com",
    "sub": "user_3p2q8mN1a0kV7tR",
    "display": "alice"
  },
  "requesting_client": {
    "client_id": "s6BhdRkqt3",
    "display": "Invoice Reconciler Agent"
  },
  "display_context": {
    "channel": "web",
    "rendered_at": "2026-11-02T07:59:30Z"
  },
  "approver_actions": [
    {
      "action": "acknowledge_notice",
      "applies_to": {
        "resource": "https://erp.example.com",
        "action": "journal-entries.write"
      },
      "condition": "irreversible_action"
    }
  ]
}
~~~

The read element renders the entry's two Q3 issuance bounds with
their registered semantics and its delegation right; because the
entry is delegable, the disclosure also carries `delegation_summary`,
a delegation notice, and a `delegation` risk dimension. The client
proposed `invoices.*`, which the authorization server narrowed to
`invoices.read`, so the read element's `narrowed_from` renders that
narrowing; the write entry is derived as proposed and carries none.
Each element states its action in `rendered`, and `mission_summary`
identifies the user-delegated authority source in
`authority_source_display`, as the issuance profile's rendering
requires ({{I-D.draft-mcguinness-oauth-mission}}). This example
chooses the `narrowed_from`, element-level `rendered`, and
`authority_source_display` members to show those facts inside the
committed disclosure; this document defines no interoperable members
by those names.
The write entry warrants a material notice and an `irreversibility`
risk dimension because posted journal entries are not automatically
reversible; `constraint_provenance` attributes the `max_amount`
bound to the Subject, who stated it in the task request. The notice is
of a high-risk class, so `approver_actions` carries its per-notice
acknowledgment ({{material-notices}}). The `requesting_client` names
the agent that will wield the granted authority. The Approver is the
Subject, so the top-level `subject` member is absent.

`consent_rendering_hash` is the prefixed SHA-256 over the JCS
{{RFC8785}} canonical bytes of the integrity-anchor envelope with
`typ` `mission-consent-disclosure`, `iss` `https://as.example.com`,
and this disclosure object as `value`. The canonical-bytes block is
the exact JCS output: a single line, UTF-8, no whitespace. It is shown
here wrapped only for layout; remove the layout line breaks, adding no
characters, to recover the canonical form. Note that JCS sorts object
member names and preserves array order.

Canonical bytes of the envelope:

~~~ text
{"iss":"https://as.example.com","typ":"mission-consent-disclosure","
value":{"approver":{"display":"alice","iss":"https://idp.example.com
","sub":"user_3p2q8mN1a0kV7tR"},"approver_actions":[{"action":"ackno
wledge_notice","applies_to":{"action":"journal-entries.write","resou
rce":"https://erp.example.com"},"condition":"irreversible_action"}],
"authority_summary":[{"actions":["invoices.read"],"constraints":[{"c
onstraint":"resource_issued_after","rendered":"Only invoices issued
 at or after 2026-07-01T00:00:00Z.","value":"2026-07-01T00:00:00Z"},
{"constraint":"resource_issued_before","rendered":"Only invoices iss
ued at or before 2026-09-30T23:59:59Z.","value":"2026-09-30T23:59:59
Z"}],"delegation":{"allowed_delegates":[{"sub_profile":"ai_agent"}],
"max_depth":2,"rendered":"AI agents can receive it, at most two dele
gations deep."},"narrowed_from":{"actions":["invoices.*"],"rendered"
:"Asked for all invoice actions; only reading is granted."},"rendere
d":"The agent can read invoices in the ERP.","resource":"https://erp
.example.com"},{"actions":["journal-entries.write"],"constraints":[{
"constraint":"max_amount","rendered":"Each journal entry is capped a
t 500.00 US dollars (USD).","value":{"amount":"500.00","currency":"U
SD"}}],"rendered":"The agent can post journal entries in the ERP.","
resource":"https://erp.example.com"}],"constraint_provenance":[{"app
lies_to":{"constraint":"max_amount","resource":"https://erp.example.
com"},"source":"subject"}],"delegation_summary":{"applies_to":{"acti
on":"invoices.read","resource":"https://erp.example.com"},"child_mis
sions":false,"delegates":"AI agents","further_delegation":true,"max_
depth":2},"disclosure_id":"disc_4pQ9z","display_context":{"channel":
"web","rendered_at":"2026-11-02T07:59:30Z"},"locale":"en-US","materi
al_notices":[{"applies_to":{"action":"journal-entries.write","resour
ce":"https://erp.example.com"},"condition":"irreversible_action","st
atement":"Posted journal entries are not automatically reversible."}
,{"applies_to":{"action":"invoices.read","resource":"https://erp.exa
mple.com"},"condition":"delegation","statement":"The agent can pass
 its invoice read access to AI agents."}],"mission_summary":{"approv
er_display":"alice (user_3p2q8mN1a0kV7tR)","authority_source_display
":"Delegated by alice from her own authority.","expires_at":"2026-12
-31T23:59:59Z","goal":"Reconcile Q3 invoices and post adjustments of
 at most USD 500 per journal entry.","subject_display":"alice (user_
3p2q8mN1a0kV7tR)"},"rendering_template_digest":"sha-256:50S2DpJfcfNG
lzi_vzZJNJbJKkknFX65rhWJWLiMyok","requesting_client":{"client_id":"s
6BhdRkqt3","display":"Invoice Reconciler Agent"},"risk_summary":[{"d
imension":"data_access","statement":"The agent can read invoices hel
d in the ERP system."},{"dimension":"spend","statement":"The agent c
an post journal entries of up to 500 US dollars."},{"dimension":"irr
eversibility","statement":"Posted journal entries alter the ledger o
f record."},{"dimension":"delegation","statement":"AI agents acting
 for the agent can read the same invoices."}],"source_hashes":{"auth
ority_hash":"sha-256:hjXlwWBY64-RPs1Z-E_gbyklNcViI5c9jiyMbE4KvFM","i
ntent_hash":"sha-256:6T-7s_f-mNW9UpfrrZh3r0HRJmU4My_EsNAf1C1U4r0","p
roposal_hash":"sha-256:p-s-EzdNQTn6RoPHXESkwVtGdk8yL1PxryNyMwroKGo"}
,"template_id":"mission-consent-standard","template_version":"2026-0
6"}}
~~~

~~~ text
consent_rendering_hash =
  sha-256:kHPpUawkce_AwSRymc1Ap78i2F2R4rfLv9-kw8X-l24
~~~

An implementation that canonicalizes the same envelope, computes
SHA-256, and encodes as `sha-256:` followed by base64url with no
padding reproduces this value exactly. A divergence indicates a JCS or
encoding difference to resolve before interoperating.

# Document History {#document-history}

\[\[ To be removed from the final specification ]]

- Changes requirements (#2094). Use the shared evidence-array anchor. Recompute
  affected disclosures before signing.

- Editorial: the rung-check pointer in Rendering-Assurance Rungs Above
  the Floor cites steps 7 and 9 of Integrity and Verification. No
  requirement changes (#1957).

- Every decision's signed `mission` descriptor carries
  `consent_rendering_hash`: the approved branch lists it without a
  condition, and a declined or narrowed descriptor carries the hash of
  the disclosure the decision was made on, still with no `id` or
  `approval_context_commitment`. Integrity and Verification checks the
  member on each branch and compares a reconstructed disclosure with it.
  A disclosure reference's paired hash is required to equal the
  descriptor's, and a verifier treats unequal values as an integrity
  failure without retrieving the disclosure (#1956).

- Material Notice Requirements makes the high-risk notices and their
  acknowledgments mandatory: each high-risk condition present gets its
  notice and an acknowledgment action, and `approved` waits for every
  high-risk acknowledgment, while other acknowledgments stay a SHOULD
  and a declined or narrowed decision is never blocked. The
  `approver_actions` member and the conformance floor reference it
  (#1945).

- Consent Disclosure states that re-verifying the submission's evidence
  renews the disclosure, since `submission_provenance_hash` commits
  each element's `verified_at` (#1927).

- Editorial (#1176): examples of the canonical Mission follow one
  dated history; an example line too long for the page is folded per
  RFC 8792. No requirement changes.

- The Consent Evidence `approver` correlates with the Mission record's
  `approval_basis.consent_principal` (#705).
- Binding to Mission Approval and the conformance floor apply at each
  human approval: a Mission instance activated by policy under a
  standing consent has no disclosure of its own (#1078).

- Defined and registered the `mission_shaping_evidence_hash` request
  parameter, which carries a client-supplied `shaping_evidence_hash`
  in the pushed authorization request into the Consent Disclosure
  object, as a commitment that is never provenance or authority.

- Removed the uncited Mission Deferred Approval reference; the
  Approval Governance Record is the cited home of approval-governance
  facts.

- Layered Rendering adds non-normative practices for a large or varied
  Authority Set, grouping and splitting, from the OAuth binding's
  Approval Comprehension, the split practice citing the architecture
  document's Mission Granularity; the evidence model cites the binding's
  rule that a committed approval surface covers the provenance facts.
  No requirement changes (#1892).

# Acknowledgments
{:numbered="false"}

This document is part of the Mission-Bound Authorization for OAuth 2.0
set and binds the approval surface to the Mission authority record.
