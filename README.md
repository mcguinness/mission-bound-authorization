<!-- regenerate: off (edited by hand; set to on to let i-d-template regenerate) -->

# Mission-Bound Authorization

An access token carries authority for a resource request. It
does not, by itself, establish the approved task that caused the
authority to exist, or whether that task remains approved. The gap
matters little while a human clicks every consent screen. It becomes
material when autonomous agents hold delegated authority for hours
across many resources, and the moment it bites is always the same
one: something looks wrong, and there is no object to ask what this
task is still allowed to do, or how to wind it down.

A **Mission** records one approval, its authority ceiling, an end
condition and its current state. Two approvals can involve the same
person and client. An operator can stop one while the other continues.

## Building another OAuth specification

Start with [OAuth 2.0 Mission](draft-mcguinness-oauth-mission-base.md).
It has no normative dependency on another draft in this repository.
The client requests a lifetime with `mission_expires_in` and supplies
`authorization_details`. The issuer records the decision. Access tokens
and active introspection responses identify that decision by
`mission.issuer` and `mission.id`. Each exchange is bounded by its
immediate source. Ending the Mission stops new issuance and limits
how long already issued credentials can be accepted.

An extension can supply its own work description, approval process and
permission types. Define how the client confirms which input was approved,
how a resource compares entries, who can verify the decision and how
completion and withdrawal are recorded. The base's *Writing an Extension*
section and mapping to [Bounded Work -00](https://datatracker.ietf.org/doc/html/draft-liu-mcguinness-oauth-bounded-work-00#section-5.1)
identify the choices left to the author. In particular, the approved
entries alone give only part of the decision evidence required by R2.

The [independent payment exercise](src/demo/test/bounded-work/README.md)
runs this contract for JWT and opaque access tokens. It adds a work
schema without the family vocabulary and separately illustrates how an
Intent Token submission could be confirmed. The latter is a proposed
mapping and negative tests. It establishes no interoperability claim
for an external issuer.

## Using the Mission family

The [Binding Profile](draft-mcguinness-oauth-mission-binding-profile.md)
selects additional specifications for applications that need a common
Intent, approval ceremony and reproducible commitments. The
[OAuth binding](draft-mcguinness-oauth-mission.md) applies those choices
to the substrate. Its package below describes that conformance claim.
An author using only the base can skip it.

## Find your path

One path, four steps: choose a verb, choose a binding, see the
minimum document package that binding needs, then go to the complete
catalog for everything else. Nothing below duplicates anything
above it.

### 1. Choose a verb

The family organizes along a verb spine: each verb answers one
question and is owned by named documents. The verbs are a table of
contents, not new machinery: each names a question an adopter
already has and points at the documents that answer it. The
[Architecture](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-architecture.html)
is the citable form of this view.

| Verb | The question | Main mechanisms |
|---|---|---|
| **Propose** | What task is being requested? | [Intent Shaping](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-shaping.html) (client-side, untrusted proposal) |
| **Approve and Record** | Who approved what, at which control point, under what governance? | [The OAuth binding](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission.html) and its peers (below); [Deferred Approval](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-approval.html); [Template](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-template.html) (consent once to a ceiling, instantiate at machine speed); one more |
| **Govern** | How does the Mission change or end? | [Status](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-status.html) (pull), [Signals](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-signals.html) (push), [Containment](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-containment.html) (issuer-held monotonic narrowing); five more |
| **Enforce Each Action** | May this exact action run now? | [Runtime contract](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-runtime.html), [AuthZEN profile](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-authzen.html), [Transaction Authorization](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-transaction-authorization.html), [Capability Binding](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-capability-binding.html) |
| **Run and Wind Down** | What happens across sessions, queues, and restarts? | [Harness](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-harness.html), [Orchestration](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-orchestration.html) |
| **Delegate** | Is new subordinate authority created? | [Child Delegation](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-child-delegation.html), [Offline Attenuation](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-attenuation.html), [Cross-Organizational Delegation](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-cross-org-delegation.html) |
| **Project** | How is existing authority honored elsewhere? | [Cross-Domain Projection](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-cross-domain.html), [Cross-Organizational Delegation](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-cross-org-delegation.html) |
| **Continue** | How does authorization survive a hop or a pause? | [Continuation](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-continuation.html) |
| **Prove** | What was approved, decided, and executed? | [Consent Evidence](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-consent-evidence.html), [Runtime Evidence](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-runtime-evidence.html), [Mandate](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-mandate.html), [Audit](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-audit.html) |
| **Analyze** | What is trusted, and what breaks if it fails? | [Architecture](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-architecture.html), [Security Model](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-security-model.html) |

Two of these are easy to conflate and the spine keeps them apart:
**delegate** creates new subordinate authority (a Child Mission, an
attenuated token); **project** honors authority that already exists
in another trust domain, creating none. A document may live under
more than one verb: Cross-Organizational Delegation both delegates
(the attenuation chain narrows authority) and projects (a relying
party in another organization honors it). This table headlines the
main mechanisms; the full verb-to-document map is one step away, in
the catalog.

### 2. Choose a binding

The binding decides where the Mission control point lives. The
bindings are peers: no production Mission deployment is known
today, OAuth brings the most deployed substrate infrastructure, and
Missions on it still require the changes its binding defines.
Maturity labels are document design maturity, never deployment
history.

| Binding | Use it when | The boundary to know |
|---|---|---|
| [**OAuth AS**](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission.html) (the published Internet-Draft) | Your Authorization Server can issue Mission-bound tokens | Portable structured authority on the token; the issuance profile to its OAuth companions |
| [**Standalone MAS**](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-authority-server.html) (Mission Authority Server) | Existing Authorization Servers cannot host Mission approval | Ordinary credentials are *joined* to Missions; high-consequence paths require Mission-bound issuance (the [Issuance Grant](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-oauth-mission-issuance-grant.html)) |
| [**AAuth**](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-aauth.html) | AAuth's Person Server (the user-held control point) owns contextual governance | Native AAuth access semantics; authority expressed in AAuth's own access model |
| [**UMA**](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-uma.html) / [**GNAP**](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-gnap.html) | Protocol research and evaluation | Experimental sketches, authored against the substrate contract |

Choose by where approval and authority can live in your estate. Use
the OAuth binding when your Authorization Server can issue
Mission-bound credentials. Use the Standalone MAS when the estate's
Authorization Servers stay as they are: credentials are joined to
Missions explicitly, each governed path needs its own enforcement
point, and a path that requires Mission-bound credentials upgrades to
Mission-bound issuance through the Issuance Grant. Use AAuth when its
Person Server is where contextual governance natively belongs. UMA and
GNAP serve named research deployments. The reference implementation
proceeds in a fixed order (the issuance-only OAuth floor, the AS-native
runtime overlay, MAS migration, then a bounded AAuth pilot); that
order follows implementation evidence and implies neither capability
equivalence nor production maturity.

New bindings are authored against
[Substrate Requirements](https://mcguinness.github.io/mission-bound-authorization/#go.draft-mcguinness-mission-substrate.html)
and claim their capabilities through a Mission Substrate Statement.

### 3. See the minimum package

Each binding's minimum package consists of the binding itself plus
every document the manifest's `adoption_requires` edges say it
cannot be deployed without, generated here so the count can never
drift from the manifest.

<!-- generated:binding-packages:start -->

| Binding | Minimum package |
|---|---|
| Mission-Bound Authorization for OAuth 2.0 | 8 documents: OAuth 2.0 Mission Anchors + OAuth 2.0 Mission + OAuth 2.0 Mission Approval Ceremony + OAuth 2.0 Mission Commitments + OAuth 2.0 Mission Intent + Mission-Bound Authorization Binding Profile + OAuth 2.0 Mission Derivation + Mission-Bound Authorization for OAuth 2.0 |
| Mission Authority Server | 11 documents: Mission Substrate Requirements + OAuth 2.0 Mission Anchors + OAuth 2.0 Mission + OAuth 2.0 Mission Approval Ceremony + OAuth 2.0 Mission Commitments + OAuth 2.0 Mission Intent + Mission-Bound Authorization Binding Profile + OAuth 2.0 Mission Derivation + Mission-Bound Authorization for OAuth 2.0 + Mission Status and Lifecycle for OAuth 2.0 + Mission Authority Server |
| Mission Context Binding for AAuth | 2 documents: Mission Substrate Requirements + Mission Context Binding for AAuth |
| Mission-Bound Authorization for User-Managed Access (UMA) 2.0 | 2 documents: Mission Substrate Requirements + Mission-Bound Authorization for User-Managed Access (UMA) 2.0 |
| Mission-Bound Authorization for the Grant Negotiation and Authorization Protocol (GNAP) | 2 documents: Mission Substrate Requirements + Mission-Bound Authorization for the Grant Negotiation and Authorization Protocol (GNAP) |

<!-- generated:binding-packages:end -->

This is adoption closure (what a binding is specified against), not
deployment topology: the Standalone MAS package includes the OAuth
binding's own text because its Statement cites it normatively, even
though a MAS deployment runs no OAuth Authorization Server.
Correcting an edge, if one turns out wrong, is a manifest question,
not a README one.

Beyond that closure, the optional
[Control-Plane Consistency profile](draft-mcguinness-mission-control-plane.md)
states topology-neutral issuer invariants and fault-conformance cases for
deployments that replicate or recover Mission state.

### 4. Go to the catalog

[`DRAFTS.md`](DRAFTS.md) is the complete document catalog: the one
link out from this path to everything else. Two of its tables are
generated from `family-manifest.json`, the same source this page's
minimum packages come from, so neither can say something the
manifest does not: every document's manifest group (the axis
DRAFTS.md's own section headings already use), and the Architecture's four
cumulative reference stacks, Baseline Issuance through High-Assurance
Agent, the same axis as its Mission Assurance Levels (their proof
obligations stay in the Architecture itself; the generated table
states only which documents reach each level). The Architecture's
five *packages*, its own orthogonal decomposition, are deliberately
not restated anywhere in this repository (see Repository use). Two
easy-to-miss pieces are worth an early look regardless: the
work-product commitment model (results carry integrity, not only
actions: the OAuth binding's Integrity and Commitments section) and
the swarm ladder (one agent to a fleet without new machinery: the
Architecture's scaling treatment). For the story told in prose
rather than protocol, the
**[Mission Handbook](https://notes.karlmcguinness.com/mission-handbook/)**
is the published narrative companion: the why before the wire.

## The mechanics

A client or a model may propose the Intent and candidate authority;
no proposal is authoritative. The Mission control point (in the
OAuth binding, the Mission Issuer) derives and bounds the Authority
Set under policy, and the approval event commits the intent and the
derived set as `intent_hash` and `authority_hash` (and the submitted
proposal, where one was made, as `proposal_hash`, keeping
what-was-asked distinct from what-was-granted), making later
alteration detectable to a verifier that retains or can
independently establish those commitments. Issuance and
issuer-mediated derivation take Mission state as authoritative
input: revocation stops the Mission Issuer from minting or deriving
further authority, while already materialized credentials and
downstream grants run only to their own lifetimes unless state-aware
runtime enforcement cuts off their use sooner.

Read as one system, the drafts define a **delegated-authority
layer**: the Mission Issuer is the control plane, holding the
approved task and distributing bounded authority; tokens, and the
policy enforcement and decision boundary (PEP/PDP) that checks them,
are its data plane.

On the wire, one small claim rides every derived token:

```json
{ "mission": {
    "id": "msn_8RfX2Lqv9TqMv4z7sA2bN1k0YpEdHc9-",
    "issuer": "https://as.example.com" } }
```

It joins issuance, enforcement, and audit to one approved task, and
it is deliberately minimal: the `authority_hash` commitment and the
record stay at the issuer, disclosed only to a caller the deployment
authorizes for audit or local verification, while the token's
`authorization_details` still carry the authority itself.

## One Mission, end to end

> "Reconcile the Q3 payables and pay approved vendors, up to 500 USD
> per invoice, by Friday."

1. The agent proposes that as a **Mission Intent**, with candidate
   `authorization_details` for the accounting and payments APIs.
2. The Mission Issuer derives a bounded Authority Set; the Approver
   approves; Mission `M1` is `active`, all three anchors committed
   (`intent_hash` over the task, `proposal_hash` over what the agent
   asked for, `authority_hash` over what was granted).
3. The agent obtains tokens for the accounting API and the payments
   API; each carries the `mission` claim naming `M1`.
4. It delegates invoice classification to a sub-agent under a
   narrower Child Mission with `M1` as parent.
5. Fraud monitoring suspends `M1`. New issuance and refresh stop at
   the issuer for the whole tree; a Runtime-Enforced deployment also
   denies the next payment action at the decision point.
6. The audit question has an answer: which approved undertaking
   caused this payment, who approved it, and what exactly did they
   approve?

OAuth already handles each credential issuance in that story. The
Mission is the object that connects them into one governed
undertaking. The walkthrough is the OAuth realization; the peer
bindings realize the same kernel on their own substrates, each
declaring its lifecycle capabilities in its Mission Substrate
Statement.

## What a Mission is not

Not merely an OAuth grant with metadata. A grant, a consent record,
a refresh family, or a PDP record can be durable and
lifecycle-bearing within one Authorization Server's administrative
domain; durability is not the difference. What none of them
standardizes is the approved-task object: the Mission joins many
grants, credentials, actors, and evidence producers (and, through
projection, trust domains) to one committed, integrity-anchored
undertaking that can create subordinate authority and be ended as
one object at its control point, with the already-materialized
credentials running to their own lifetimes unless state-aware
enforcement cuts them off sooner (a residual the drafts document
rather than hide).

Nor is it the neighbors it composes with. RAR (Rich Authorization
Requests, RFC 9396) still describes requested and issued authority;
the Mission is the approved task that authority derives from, and
Mission state is authoritative input to the gates on its continued
derivation. A workflow, job, or session identifier names execution
state and carries no approved authority; a Mission is an
authorization object with an Approver and a lifecycle. A Transaction
Token carries call-chain context within a domain for one request;
the Mission is the durable task record above it. Agent identity
still says who is acting; the Mission says what for. Policy engines
still decide each action; the Mission supplies the task, authority,
and lifecycle context a Mission-aware decision consumes.

## The standards proposal

The family proposal combines the
informative **Architecture** (the model), the normative **Mission
Substrate Requirements** (the binding-neutral kernel contract, which
publishes before or with any binding claiming conformance to it),
and the **OAuth issuance binding**. The independent OAuth base has a
smaller contract for draft authors outside that family. The choice of first
binding is infrastructure, never maturity; no production Mission
deployment is known today on any binding. The remaining
documents are design exploration and independently selectable
companion work with declared dependencies (runtime, lifecycle,
evidence, and cross-domain profiles on their own timelines), not a
request to standardize the whole suite (its current count is one link
away, in [`DRAFTS.md`](DRAFTS.md)'s generated summary). Anything beyond
that chartering surface enters
scope only as the community pulls it.

The suite takes its name from the model; the OAuth binding's title,
"Mission-Bound Authorization for OAuth 2.0", names what it is: one
binding of the model. Its OAuth companions refer to it as the
**issuance profile** (it governs issuance and derivation on that
substrate).

## The minimal implementation

The first useful piece is one binding, not the suite. A minimal
conforming OAuth deployment implements the OAuth binding alone:
Mission Intent
submission, Authority Set derivation, the committed Mission record
with its integrity anchors, the `mission` claim, and issuance
bounded by the subset rule and gated on Mission state (revocation by
Mission is the kill switch). The authoritative checklist,
including the distinct client and resource-server obligations, is
the binding's
[Conformance section](https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission.html#name-conformance);
this page does not duplicate it.

What that binding alone does **not** protect, by design:
already-issued tokens run to expiry (prompt cutoff needs
introspection, Status, or the runtime layer); completed actions are
not undone; off-path execution by a compromised agent is the runtime
layer's territory; prompt injection is constrained
(inert intent text, fixed authority), not prevented; and
information-flow leakage within approved authority is out of scope.

## Composes with what you already run

| You already run | The relationship |
|---|---|
| RAR (RFC 9396) | The Authority Set's wire syntax; the Mission adds the approved task it is derived from |
| Token Exchange and `act` (RFC 8693) | The AS-mediated delegation rail; the Mission binding preserves the governed task across derived authority (offline attenuation deliberately works without it) |
| Cross-App Access (XAA), via ID-JAG | The cross-domain rail the projection profile binds Missions to |
| Transaction Tokens | A different-layer neighbor: call-chain context within a domain, while the Mission is the durable task record above it |
| AuthZEN | The decision wire the runtime contract binds to |
| Security Event Tokens (RFC 8417) / OpenID Shared Signals Framework | The rail lifecycle Signals ride |

These mechanisms occupy adjacent layers: Mission-Bound Authorization
is designed to compose with them, not to replace them.

## Running code

The reference implementation under [`src/`](src/) (a pnpm monorepo)
builds on the OAuth binding and implements its runtime, lifecycle,
delegation, and
transaction surfaces tracked row-by-row in
[`src/SPEC_VERSIONS.md`](src/SPEC_VERSIONS.md);
[`src/DEMO.md`](src/DEMO.md) runs the flow end to end, and
[`src/docs/issuance-only-deployment.md`](src/docs/issuance-only-deployment.md)
describes the proposed issuance-only reference deployment: a Mission-aware
AS and Resource Servers that need not be Mission-aware.
[`src/docs/initial-runtime-deployment.md`](src/docs/initial-runtime-deployment.md)
is the contract for the adopted first runtime target (#253, D284): that floor
plus a runtime PEP and PDP on the payments resource. The abstract Mission
substrate supplies no common token format or authority vocabulary; both
deployments use the OAuth binding's Mission-bound tokens and
`mission_resource_access` entries.
[`src/docs/mas-pilot-deployment.md`](src/docs/mas-pilot-deployment.md)
records the first evidence slice of the second reference path (#818):
ordinary tokens from a separate estate issuer, joined to Missions at a
gateway under a versioned mapping contract.
[`conformance-manifest.json`](conformance-manifest.json) maps each
inventoried requirement in its audited specification set to tested,
partial, or todo coverage.

## Status

The OAuth binding is a published Internet-Draft on the IETF
[Datatracker](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-mission/);
the companions are editor's copies in this repository, on their own
timelines. This repository labels every document on five independent
axes, none of them IETF statuses: a **role** (core, adapter-binding,
companion, or guide) that never changes with maturity; a **spec
maturity** (candidate, experimental, sketch, or not applicable for a
guide) gated on the document's own claimed interface, not on a
coverage percentage, so implementation incompleteness cannot stand in
for protocol quality; an **intended standards category** (`std`,
`exp`, or `info`) from the document's own front matter, a statement of
requested RFC category, never of WG adoption, approval, or publication
state; **implementation/conformance**, derived per document from
`conformance-manifest.json` and shown beside spec maturity rather than
folded into it; and a **maintenance class**. A candidate document's own
Introduction cannot claim, in prose, that its interface is unstable
while the manifest calls it a candidate: that contradiction is
machine-checked. `DRAFTS.md` renders all five axes and their
family-wide counts, generated from the manifest and the conformance
ledger.

## Repository use

Drafts build with the IETF
[i-d-template](https://github.com/martinthomson/i-d-template):

```sh
make draft-mcguinness-oauth-mission.txt   # one draft
make                                       # everything
```

Validation:

```sh
node scripts/check-family-manifest.mjs        # inventory, catalog, metadata, candidate gate (chains the Statement check)
node scripts/check-conformance-manifest.mjs   # requirement rows against the spec texts
node scripts/generate-drafts-index.mjs --check # DRAFTS.md's index, family-counts, and reference-stacks blocks; README's binding-packages block; no draft carries a Status section
node scripts/test-family-manifest.mjs         # fixture tests: role derivation, each candidate-gate criterion, the two regex tripwires
```

Operational references, not the catalog (that is one link, Find your
path's step 4, to `DRAFTS.md`, and it is not repeated as a link
here): [`DEPENDENCIES.md`](DEPENDENCIES.md) (dependency status,
inside and outside the family), [`conformance-manifest.json`](conformance-manifest.json)
(requirement-level conformance coverage), and
[`family-manifest.json`](family-manifest.json) (the exhaustive
machine-readable inventory this page, `DRAFTS.md`'s generated
tables, and the conformance ledger are all built from).

Each manifest entry carries `verbs` (the spine position), a
one-sentence `summary`, a `pull_when` adoption trigger, `role`,
`spec_maturity`, `maintenance`, and typed edges in two layers: the extracted citation
graph (`normative_references` and `references`, drift-checked both
ways against each draft's own front matter) and the authored
adoption graph (`adoption_requires`, the unconditional deployment
dependencies that alone close transitively, validated as a subset of
the normative references; and `requires_when`, conditional edges
naming what activates them; a normative reference is not a
deployment dependency). The Architecture's OAuth reference stacks
are transcribed in the top-level `reference_stacks` object, with the
freshness source modeled as explicit alternatives; the transcription
is structurally validated in CI (fidelity to the Architecture's
prose is an editorial obligation) and provisional until v0 proper
passes its publication gate, and the Architecture's five *packages*,
its own orthogonal decomposition, are not restated anywhere in this
repository.

The checker regenerates nothing silently: DRAFTS.md's index and
reference-stacks blocks, and this README's Find-your-path "Minimum
package" table, are all checked for freshness against the manifest,
never rewritten in CI. It holds this README to four rules: it links
the catalog and dependency reports, every backticked draft token is
a real manifest slug, every editor's-copy link targets one, and the
generated binding-packages table matches what `BINDING_SLUGS` (the
Mission Substrate Statement registry) and each binding's
`adoption_requires` closure compute. DRAFTS.md's own two generated
blocks are held to the matching freshness rule.

Contributions: see [`CONTRIBUTING.md`](CONTRIBUTING.md);
substantive design changes go issue-first.
