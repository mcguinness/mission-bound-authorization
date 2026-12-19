# Bounded work interoperability exercise

From `src`, run `pnpm exec vitest run demo/test/bounded-work`.
The servers use temporary loopback ports and test credentials. Each
test supplies its own issuer, resource identifier, public key and clock.
Every test starts at one fixed instant and passes it to each JWT
verification. No clock change affects the host. The independent client
(`client.ts`), payment server and auditor (`auditor.ts`) use the HTTP
contract and public keys. None imports the AS's comparison, record,
lifecycle or family code, nor any reference code, and
`scripts/test-family-manifest.mjs` checks those imports. The test harness starts the processes' listeners,
controls time and failure injection, and forges the malformed requests
that probe a server outside the client.

## Payment type and trust

The type `https://pay.example/types/fixed` is a closed RAR entry.
It authorizes one operation at a time. Its fields are `type`, one
`locations` URI, `actions: ["pay"]`, a merchant the deployment
admits (`shop` unless a test admits another), currency `USD` and a
positive safe integer `max_minor` in cents. A requested entry grants no
more than an approved one when every member is the same and the integer
is no larger. No aggregation, coercion or conversion applies when
entries are compared. Before review the schema server can enrich a request: it
resolves a configured merchant alias to `shop`, and refuses an alias it
does not know. The schema profile defines an alias and its canonical
identifier as one merchant, so the enriched entry grants no more than
the requested one. The manager sees both entries and approves the
canonical one. The record, every token and the RS use `shop`, and the decision
view keeps the submitted entry. The approved canonical value is fixed for
the Mission: after the mapping sends the alias to another merchant, the
RS refuses that merchant under the Mission's tokens, a refresh and the
record keep `shop`, and an exchange naming the other merchant or the
alias is refused. Only a new approval resolves through the new mapping. In the schema
case the AS binds its assigned `work_id` to exactly one Mission and
returns it outside the entry. The RS compares the task reference with
the authenticated value. A different, missing or invented reference
fails, and a Mission request cannot propose one.

The client is confidential. The test approval channel authenticates
Alice or Bob directly, or Alice's manager in the schema case. In the
base case the user who approves a Mission request is its resource
owner; a signed external input names Alice. Opening a pushed
request consumes its `request_uri` and starts an interaction the AS
allocates, with its approval event identifier. The decision names that
interaction, and a retried or competing delivery receives the first
outcome. The record reader holds a client
credentials token for the Mission Record endpoint, with the endpoint
URL as audience and `mission:read`. The operator ends work with client
authentication and no access token, or with a token carrying
`mission:end`. A per-Mission policy authorizes each read and end. The
client ends its own Mission by revoking its refresh token at the RFC
7009 endpoint. The auditor can resolve an issuance by a protected
digest. Test credentials and record retention last for the run.
A separate authenticated channel is simulated by the notification
callback. Access tokens live 60 seconds unless a test sets another
lifetime, and are signed with ephemeral keys the AS publishes at its
`jwks_uri`: Ed25519 by default, RS256 or ES256 when a test selects it.
The resource reads the JWKS and accepts EdDSA and RS256 (RFC 9068
Section 2.1), not ES256 or `none`. It applies the base's acceptance
window, 300 seconds unless configured lower: it refuses a JWT whose
lifetime exceeds the window, and allows a configured clock tolerance,
zero by default, only up to the window less the token's lifetime. It
uses either per-operation introspection
or local validation. A test can turn on a bounded introspection cache,
off by default. It reuses an active response while the response's age
is under a configured bound, 20 seconds in the tests, so that the
bound and not the token's `exp` decides. The age counts from the AS's
observation: the earlier of the response's `Date`, which the AS sets
from the test clock, and the request's sending less any `Age`
(RFC 9111 Section 4.2.3). A hit never resets it. A response already
that old establishes nothing, and an unavailable lookup past the bound
refuses. Without a cache of its own the resource still bounds a
response's age by the window, and an `Age` it cannot parse as a
non-negative integer establishes nothing. A notice that the Mission
ended stops reliance at once, and so does an introspection response
that reports it `terminated`. A response that reports any other state
than `active`, recognized or not, stops reliance on the Mission until a
later observation reports it active; the resource keeps no such
response. The AS discloses the Mission's state in an inactive response
only when a test turns that on (`control.disclose`), as the reference
does; otherwise `{"active":false}` says nothing about the Mission. A
test intermediate cache adds transit delay, or serves a kept response
with its `Date`, its `Age` or both. A test proxy (`proxy.ts`) in front
of the introspection endpoint can rewrite a response. The resource
enforces a DPoP binding (RFC 9449): a token with `cnf.jkt` needs the
`DPoP` scheme and a proof by that key, and only a token it has
validated this way and that is addressed to it gets a `mission_denial`
attribute. The AS binds an ordinary token, or a refreshed access token,
to the key of a DPoP proof presented at the token endpoint. Its
challenges carry `resource_metadata`. The
deployment classifies the resource as Mission-governed, so the AS
issues no ordinary token for it. A test clears that classification
only to mint a credential issued before it. A labelled hook rewrites
the first token response to inject a downgrade. These choices and the
sample type are public fixture parameters.

## Discovery

`mission_supported` declares that the AS accepts a Mission request
using only the base's members. The base server advertises it and
`mission_record_endpoint`, and no member of Mission Intent, the
Approval Ceremony, Commitments or the Binding Profile. The profile and
schema servers apply their choices to every Mission, so they do not
advertise it. The profile server advertises its own members instead,
and the schema server `example_schema_profile_supported`, which
belongs to the external schema profile the fixture models and to no
Mission specification.
In the external case `agent`'s registration requires the signed input
and another Mission client can send a base-only request, so that
server advertises `mission_supported`. The client sends a base-only
request only where `mission_supported` declares it, a profile request
only where `mission_binding_profile_supported` does, and a schema
request only where `example_schema_profile_supported` does. Every
configuration advertises `mission_record_endpoint`.

## Client decisions

`client.ts` also holds the client's work loop, which makes the base's
client decisions itself. A test observes them through `proxy.ts`, an
HTTP proxy in front of the AS or the resource that records each request
and rewrites a chosen response to forge a failure case. The proxy is
test infrastructure, not a party, and makes no Mission decision. The
client discovers the AS through the proxy, so every request it sends
the AS passes there; the approval channel goes direct.

- It never uses a first token response without `mission_id`, or with
  an altered profile confirmation, for the work: it calls the resource
  with none of its tokens and revokes both at the RFC 7009 endpoint.
- Every request it sends with `mission_expires_in` carries
  `authorization_details`; asked for one without them, it sends
  nothing. Every exchange names the access token type.
- `mission_error`, with any value, ends the work: no further token
  request. A `mission_refusal` keeps the grant. The client retries
  `suspended` automatically, twice, and stops automatic retries for a
  reason it does not recognize until its user asks.
- A Mission Record read showing `terminated`, with any reason, ends the
  work for good. Another state, recognized or not, stops reliance until
  the record shows `active`.
- A `mission_denial` value it does not recognize gives no remedy beyond
  the error code's: a refresh for `invalid_token`, nothing for
  `insufficient_scope`. Only `mission_required` sends a new Mission
  request.

## Redacted trace

The paths below identify the corresponding calls in `independent.test.ts`.
The client fetches issuer and protected resource metadata before PAR.

| Call | Observation |
|---|---|
| POST /par, GET and POST /authorize, POST /token twice for distinct requests | W1 and W2 have distinct qualified identities and separate refresh tokens. Retrying an approval, even after the request expires, returns the same code. An incorrect verifier cannot redeem it. A PAR without `authorization_details` gets `invalid_request`. |
| PAR, approval, then redemption at three instants | The Mission's `created_at` is the approval instant and `expires_at` adds the requested lifetime to it. Each JWT carries the `mission` claim, the granted entries and an `exp` within `expires_at`. |
| First token response without `mission_id`, or with an absent or inconsistent profile confirmation (injected) | The client does not use the tokens and revokes them. |
| GET /missions/W1 and GET /audit/digest | The verifier and RS name W1. An entitled reader can recover the facts of the decision. |
| GET and DELETE /missions/W1 with each credential | No credential gets 401 with a challenge and no error code. A payment token gets 401 `invalid_token`. A token without the operation's scope gets 403 `insufficient_scope` before lookup. A Mission the caller may not read or end returns the same 404 as an unknown one. A token with client authentication gets 400 `invalid_request`. A failed operator authentication gets 401 `invalid_client`. |
| Exchange W2 for 60000, then 25000, then exchange the result for 40000 | Refusal, success without refresh, refusal. A fresh approval of 60000 leaves W2 intact. |
| POST /pay for 25001 using the narrower token | 403. A payment of 25000 succeeds. |
| DELETE /missions/W1 with the operator while issuance is unavailable | 204. Retrying, even after the deadline, returns 204 and preserves the original end. The read token alone gets 403. |
| POST /revoke with W1's refresh token, then with W2's access token | W1 ends `revoked` and its refresh gets `mission_error`. W2 stays active and refreshes. |
| Redeem a code twice, or present a replaced refresh token (rotation on) | The lineage is revoked and the Mission ends `revoked`, or keeps an earlier reason. The replaying request gets `invalid_grant` with neither `mission_error` nor `mission_refusal`. Every credential of the lineage is then refused. |
| Refresh or exchange W1 after ending | No token. The authenticated caller gets the terminal reason. A separate run ends before code redemption. |
| POST /pay immediately after ending and at the cutoff | Introspection refuses immediately. Local acceptance stops on notification or at expiration. A notification for W1 leaves W2 accepted. Introspection reports a token past its own `exp` inactive while its Mission is active. W2 can still refresh and pay. |
| Schema: a task, a completion report, then the cutoff | The kept instance, signed or cached, answers inside the window and nothing after. The record and audit link still resolve. A refresh, an exchange, a PAR naming W1's `work_id` and W2's token with it are refused. |
| POST /pay with no token, a bad token, an excess amount, under a suspension, or after a reported ending | A challenge without an error code, `invalid_token`, 403 `insufficient_scope`, and `invalid_token` alone for the last two, an ending outranking the amount check. A refresh then reports the suspension as `mission_refused` and keeps the refresh token usable, and the ending as `mission_error`. |
| Request an ordinary token, then present one issued before classification | The AS refuses it with `invalid_target`. The RS answers 401 `invalid_token` with the resource metadata location and `mission_required`. |

The AS revokes the lineage on replay of a redeemed authorization code
and on presentation of a replaced refresh token (rotation is a test
switch, off by default). Replay ends the Mission `revoked` unless it
has already ended, whose recorded reason stays. The replaying request
carries neither Mission member. A wrong verifier is no replay and
leaves the code usable.

The base case deliberately has no task language. The external schema
case adds a work reference that task requests carry
([Section 3.4](https://datatracker.ietf.org/doc/html/draft-liu-oauth-authorization-schemas-01#section-3.4)
of the schemas draft). The task description, accountable manager,
completion criterion, decision view and cause history are fixture
choices. The run illustrates the nine rows of Table 3 in
[Bounded Work -00, Section 5.1](https://datatracker.ietf.org/doc/html/draft-liu-mcguinness-oauth-bounded-work-00#section-5.1).
It exercises this type, not every feature of the external draft.

## What each role can verify

| Role | Base case | Schema or profile case |
|---|---|---|
| Client | Distinct approvals, expiry, downscope, refresh, a response without `mission_id` refused, and ending by revoking its refresh token | Profile first delivery confirms the submitted Intent and local subject |
| Issuer | Frozen approved entries and refusal after ending | Schema binds the manager, work, completion and first cause. A profile server refuses a request without `mission_intent` |
| Resource | JWT and introspection checks enforce audience, amount, deadline and earlier knowledge. Challenges carry RFC 6750 error codes and `mission_denial` only | Schema rejects the wrong task or another merchant even if the charge would fit |
| Reader and operator | Read and end need `mission:read` and `mission:end` and a per-Mission grant. Ending W1 preserves W2 | Signed GET after DELETE proves current state and first reason. It cannot attribute the ending to that DELETE |
| Auditor | A protected lookup links a credential digest to one issuer and approval. A separate auditor (`auditor.ts`) verifies an access token's signature with the issuer's JWKS and names the Mission from `mission.id`, but takes its current state only from a Mission Record query: after W1 ends it still verifies W1's token and reports W1 ended, never active | Retention and cross-organization verification remain deployment choices |

The signed-read fixture authenticates test principals over loopback.
It checks exact media type, signature, issuer, Mission, audience,
nonce syntax and freshness, and requires an endpoint token with
`mission:read`. It uses a pinned test key, an in-memory record and a
simulated operator credential. It does not exercise mutual TLS,
remote key discovery or a production policy decision point.

## Signed external input

Run `pnpm exec vitest run demo/test/bounded-work` from `src`. The external
case in `independent.test.ts` exercises a subset of
[Pattern B](https://datatracker.ietf.org/doc/html/draft-chen-oauth-agent-intent-token-05#section-4.2).
A configured issuer signs an attested instruction. The holder signs a
Request Object covering that input, its payment request, PKCE challenge,
resource and lifetime. PAR takes the authenticated client's identifier
and the Request Object. The approval interaction confirms the exact input
digest and Mission identifier before the client accepts the first response.
These interaction fields introduce no OAuth response members.
A test switch makes the server read the Request Object as plain JAR and
ignore the signed input. It then admits an entry above the signed
ceiling and answers a base success. The client finds no confirmation of
its input, or a confirmation of another input or Mission, and revokes
the tokens without presenting them.

The server accepts the approval context `attested_instruction` only.
It treats `explicit_consent_ui` from the configured host as wrong,
because that value claims consent at the Intent Issuer's own interface.
It does not support `device_attested_instruction` or an unknown value.
An attested instruction obtains no token by itself. Alice approves at
the authorization server, and Bob cannot approve for her.

Two concurrent approvals run through narrowing and withdrawal under
both local and introspected validation. The AS checks a strict payment
ceiling, rejects repeated input instances and checks withdrawal by
instance or mandate at issuance. The Mission Record's decision view
keeps the digest of the input the approver confirmed. The ordinary
base deployment rejects the extra input. `intent-token.test.ts` also exercises provenance and
confirmation failures. This example uses fixed trust and a local
withdrawal set. It does not implement a general Intent Token issuer,
Pattern A, delegated inputs, step-up confirmation or cumulative limits
across instances.

An input can carry the private claim `example_cumulative_max_minor`.
The AS then keeps a ledger per `intent_id`. Each access token it
issues under that input reserves its `max_minor`: by code, refresh or
exchange, and by renewal, which no test exercises. Nothing settles or releases a reservation.
PAR refuses an entry above the limit. A refresh beyond the limit gets
`mission_refused` and an exchange `invalid_request`, each with
`mission_refusal` `example_cumulative_limit`. The Mission continues,
the grant stays usable and issued tokens stay valid. While the check
is unavailable the AS answers 503 `temporarily_unavailable`, issues
nothing and changes no reservation. The fixture has no step-up. An
input whose ceiling lists `return_to_user_actions` is refused at PAR,
because the closed type admits no other member.

Each `intent_id` approves at most one Mission. A reissued input keeps
the `intent_id` under a new `jti`. A retried request that carries one
gets no second approval, and PAR refuses one once the Mission exists,
whether its work continues or has ended. A reissue therefore cannot
restart the cumulative limit or revive ended work.

## Intent Token Pattern B incompatibilities

Each row is a point where Pattern B of
[draft-chen-oauth-agent-intent-token-05](https://datatracker.ietf.org/doc/html/draft-chen-oauth-agent-intent-token-05)
does not map onto the base without an extension or a private
agreement. Section numbers are those of -05. The last column says what
the fixture realizes.

| -05 | Pattern B | Base | Fixture |
|---|---|---|---|
| 4.2 | The client sends the Intent Token in an `intent_token` PAR parameter. | No such parameter. A base server refuses it. | Private agreement. The token travels in a Request Object that the holder signs, and `agent`'s registration requires it. A bare `intent_token` parameter is refused. |
| 4.2, last paragraph | An AS without stateful sessions rejects a PAR that carries the token. | A server that does not know the member can ignore it inside a Request Object and answer a base success. No base member confirms an extension's input. | Realized in the client, by private agreement. The approval interaction confirms the issuer, the input digest and the Mission. A response without that confirmation is discarded. |
| 5, step 1 | The AS obtains the Intent Issuer's keys through RFC 8414 metadata. | Outside the base. | Not realized. One pinned key. |
| 5, step 2 | Revocation of the `jti` or `intent_id`, through a Status List where a PDP is separate, and an entitlement check at the time of use. | No input revocation or entitlement check. Ending a Mission is the base's own mechanism. | Partly. A local withdrawal set by `jti` or `intent_id`, checked at issuance, ends the Mission. No Status List. No entitlement check after approval. |
| 5, step 3 | Proof of possession of the `cnf` key by DPoP or mTLS. | The base does not bind an input to a client key. | Private agreement. The holder's signature on the Request Object proves the `cnf.jkt` key. No DPoP or mTLS at PAR. |
| 4.2, step 3; 5, step 4 | An unsupported `approval_context` is rejected. Local policy decides whether consent or step-up is needed. | Approval is the AS's own decision. | Realized. Only `attested_instruction` from the configured host, and Alice always approves at the AS. |
| 5, step 5 | A request beyond the envelope gets `invalid_target` or `insufficient_scope`. | `invalid_authorization_details` (RFC 9396). | Realized with the base's error code. A Mission entry stays strictly below the ceiling. |
| 2.2; 5, step 6; Appendix D | A cumulative limit inside `authorization_details`, kept per `intent_id` as reserved, settled and released amounts, per currency. | The closed payment type has no such member. The base has no ledger, and its refusal reason registry has no initial values. | Partly. A private claim, one currency, and each issued token reserves its `max_minor` with no settlement or release. The refusal reason is a private value. |
| 6 | A downstream token lasts only for the immediate call. | A base access token serves any number of operations until `exp`. | Not realized. The ledger bounds what the AS issues, not what the resource accepts. |
| 6 | A downstream token SHOULD be sender-constrained and SHOULD carry provenance such as `intent_id`. | The token carries `mission` and the granted entries. | Not realized. Bearer tokens without `intent_id`. The record keeps the input digest. |
| 5, step 7; Appendix C | Return-to-user step-up before a listed action, or `interaction_required` for an asynchronous task. | Outside the base. | Not realized. The closed type refuses any extra member at PAR with `invalid_request`, `return_to_user_actions` included. |
| 2.2 | A published maximum Intent Token lifetime, enforced on `exp`. | Outside the base. | Not realized. The Mission's `expires_at` stays within the input's `exp`. |
| 2.2 | `intent_id` stays invariant across reissue, so state carries over. | No input identity. | Partly. One Mission per `intent_id`. A reissue is refused rather than carried over: it gets no second approval, no fresh limit and no revival, and no state crosses instances. |
| 4.1; 4.2, step 4 | Pattern A exchanges govern each step of the Pattern B session. | A base exchange takes a Mission-bound access token, not an Intent Token. | Not realized. Pattern A is refused. Narrowing uses the base exchange. |
| Appendix G | The AS maps (`iss`, `sub`) to a local account by federation policy. | Outside the base. | Fixed configuration. The host's `alice` is the AS's Alice. |
| Appendix E | Agent Delegation Proofs. | Outside the base. | Not realized. |

## Authorization schema -01 incompatibilities

Each row is a point where
[draft-liu-oauth-authorization-schemas-01](https://datatracker.ietf.org/doc/html/draft-liu-oauth-authorization-schemas-01)
does not map onto the base without an extension or a private
agreement. Section numbers are those of -01. The last column says
whether the schema case realizes the point, partly realizes it or does
not.

| -01 | Authorization schema | Base | Fixture |
|---|---|---|---|
| 2, Approver | The approver is authenticated, entitled to approve the bounds and recorded on the approved instance. A manager can approve work for an employee. | A specification can define approval by another party, with the record member that names that party. | Partly. Alice's manager approves her work. The record's fixture `decision` member names the manager and `sub` stays Alice. The closed entry records nothing. |
| 3.1 | A URI type value SHOULD dereference to a JSON Schema document. Type identity is byte for byte. | Outside the base. | Partly. `https://pay.example/types/fixed` is compared byte for byte and serves no document. |
| 3.3; 3.4; 12.2; 12.3 | `work_id` is a framework field that can appear in an instance. The AS makes it available, for example in the enriched `authorization_details` or the token response. | No such member. `mission_id` and the `mission` claim name the approved work. | Realized by private agreement. The AS assigns one `work_id` per Mission and returns it outside the closed entry, as a token response member, a JWT claim and an introspection member. -01 registers none of them. The record keeps it. |
| 3.3; 3.4 | A task carries the AS-assigned `work_id` verbatim, and the RS evaluates the task against the work. "Clients MUST NOT invent work_id values." | No work reference. The RS enforces the carried entries. | Realized by private agreement. A task call to the RS carries `work_id`. The RS refuses one other than the token's, an invented one included, with 403. |
| 2, Task; 3.4; 6.3; 8 | A task-level authorization request names its work by `work_id`. The AS accepts one while the work is active, and refuses one naming ended work with `invalid_request`. | A request with `mission_expires_in` asks for a new Mission, and no parameter names an existing one. Further tokens under a Mission come by refresh or exchange. | Not realized. A Mission request naming any `work_id`, live or ended, gets `invalid_request`. A narrower token for a task comes by exchange, which an ended Mission refuses with `mission_error`. |
| 3.3, `work_ref`; 3.6; 6.2; 7.1 | A task token can carry an AS-assigned `work_ref`, and a token can carry `schema_ref` in place of the inline instance. The RS resolves either from a cache or by introspection. | A JWT access token MUST carry the `authorization_details` it grants. An introspection response for an opaque token carries them too. | Not realized. Tokens and introspection responses carry the entry inline. |
| 3.3, `evidence_ref`; 8 | An evidence reference, like the `work_id`, stays a record locator after the work ends. Its existence does not establish current permission. | Verifying a historical approval never replaces a check of current state or reopens a terminated Mission. | Partly. No `evidence_ref` member. After the ending, the record keeps the `work_id` and the decision, and the audit lookup by token digest still resolves. Neither authorizes a next task. |
| 3.4; 7.2 | A schema can define cumulative constraints. The RS keeps their state across the tasks of a work, and the AS does not track usage. | No usage state. The RS enforces each operation against the carried entries. | Not realized. The closed type has no cumulative member, so the RS checks each payment against `max_minor` alone. The Intent Token case keeps its cumulative limit at the AS. |
| 3.5; 6.4 | Administrative and proposed guardrails bound every approved instance of a type. A proposed user limit needs the resource owner's consent. | The AS can narrow requested entries under its policy. No guardrail instances. | Not realized. |
| 4, step 4 | The AS can add normalized content, but MUST NOT alter the instance's semantic meaning without client consent. | An approved entry grants no more than the requested one and is never widened. | Realized by private agreement: the schema profile treats an alias and its canonical identifier as one merchant. The AS resolves a known alias before review, the manager sees both entries, and an unknown alias is refused. |
| 5.1; 5.3 to 5.6; 12.4; 12.5 | The RS guides the client with `insufficient_authorization` and a `schema_profile_uri` naming a profile document, and lists profiles in `schema_profiles` metadata. Section 5.1's example answers 401. | Outside the base. | Not realized. No profile document, `schema_profile_uri` or `schema_profiles`. |
| 5.2; 5.7, class 2; 7.3 | A task outside the approved bounds of active work gets 403 (7.3) with `insufficient_authorization`, which Section 5.2 prefers to `insufficient_scope` for a boundary constraint. | `insufficient_scope` for an operation outside the carried authority. | Partly. 403 with `insufficient_scope`, for an excess amount, another merchant or another `work_id`. |
| 5.7, class 1; 7.3 | Ended work gets `insufficient_authorization` (5.7), and the client MUST NOT retry under an equivalent authorization. Ended work, or an instance the RS cannot retrieve, gets 403 (7.3). `invalid_token` means only the credential is invalid. | `invalid_token` when the Mission is not active. The client learns why from the AS, for example by a refresh. | Not realized. 401 `invalid_token`. A -01 client reads it as a bad credential and refreshes, and the AS then refuses with `mission_error`. |
| 6.1, step 2; 6.3 | An unknown type or field, or a value out of range, gets `invalid_request`. Common fields beyond the client's registered permissions get `invalid_scope`. | The base relies on RFC 9396, whose Section 5 requires `invalid_authorization_details` for an entry that does not conform to its type. The subset rule uses the same code. | Not realized. An unknown merchant at PAR, and an unknown member or another merchant at exchange, get `invalid_authorization_details`. |
| 8 | Work ends `completed`, `withdrawn`, `terminated` or `expired`. Which party reports completion is deployment-defined. | `termination.reason` is `revoked` or `expired`. A specification can register further reasons and supplies completion operations. | Partly. A fixture endpoint takes `completed` from the agent and `withdrawn` from the manager, and an operator's end records `terminated`. The reason stays `revoked` or `expired`. A private `cause` member keeps the -01 reason, and the signed read omits it. |
| 10.3 | An RS that observes `active: false` MUST fail later verifications of that token, and SHOULD drop cached content when the token expires. | Reuse a response only while its age fits the window, and stop relying on a Mission once the AS reports its end. | Partly. A cached response is never used past the token's `exp`, and an ending notice stops reliance at once. The cache keeps only active responses and records no `active: false` answer, so a later lookup is bounded only by the age of what it receives. |

The two denial rows and the error code row are conflicts rather than
gaps: no response satisfies both documents. The fixture follows the
base and RFC 9396.

## Renewal forms and the workload grant

`renewal.test.ts` exercises the `grant` and `none` forms. The Mission
clients `agent`, `worker`, `peer` and `kiosk` are confidential. Each
has a configured form, `refresh` unless a test sets another, and a
registration: the Mission Record endpoint scope values it may obtain
(`mission:end` for all but `agent`) and whether it may receive refresh
tokens. The AS fixes the form when approval creates the Mission, so a
later configuration or registration change leaves it unchanged. The
Mission Record does not show it. The first token response of a `grant`
or `none` Mission carries no refresh token. Both forms use the same
PAR, approval and code redemption. On the code path the base admits
`grant` where a renewal grant's specification applies to the client;
the fixture's workload assertion plays that specification here.

A test Workload Identity Provider, `https://wip.example`, signs
renewal assertions with its own ES256 key and JOSE `typ`
`example-workload-grant+jwt`. The assertion is shaped like a workload
authorization grant but is not one: it carries the base's `mission`
claim (`id`, `issuer`) as its selector. Its other claims are `iss`,
`sub` (the agent identifier), `aud` (the AS issuer), `iat`, `exp` at
most 60 seconds later, `jti`, and optionally `cnf.jkt` (RFC 7800). It
is presented at the token endpoint as an RFC 7523 JWT bearer
assertion, without client authentication. Fixture configuration maps
the issuer-qualified pair (`iss`, `sub`) to a Mission client, so no
agent needs its own registration. At creation a `grant` Mission
records that client as the party that may renew it. A renewal checks
the signature, `typ`, issuer, audience, lifetime, an unused `jti`, a
DPoP proof (RFC 9449) for the `cnf.jkt` key when the assertion carries
one, the mapping and the Mission's renewal authorization. Any failure,
including a missing, invalid or other-key proof and an unknown Mission,
is `invalid_grant` with no Mission member. Only then does an ended Mission get
`mission_error`, and after that a suspended one `mission_refused` with
`mission_refusal: "suspended"`. A renewal stays within the Approved
Authority, carries no refresh token, binds its access token to the
proof's key when one is presented, and consumes its `jti` only when it
issues, so the same assertion succeeds once a suspension clears. The
payment resource enforces a DPoP binding on every token it receives,
but no test presents a renewed bound token to it.

`suspended` stands for a state another specification registers, which
a test sets and clears. While it holds, an exchange gets
`invalid_request` with `mission_refusal`, introspection reports the
Mission's tokens inactive, and a first issuance through a validated
code spends the code and ends the Mission `revoked`, as the base
requires.

At creation of a `grant` or `none` Mission the AS records an ending
authorization for that Mission's client and resource owner. It holds
for an endpoint token issued to the client for that owner, which the
client obtains through PAR with the endpoint as `resource` and
`scope=mission:end`, the owner's approval and code redemption. It
holds for the client acting for itself (client authentication, or a
client credentials token carrying `mission:end`) only where the
fixture's explicit client-wide policy named the client when the
Mission was created and still names it at the request. Adding the
policy later never widens an authorization recorded for the owner;
withdrawing it stops the client's own credentials, while the owner's
token, the operator and expiry still end the Mission. The same policy
gates a client's own `DELETE` of a `refresh` Mission that the Mission
Record policy lets it end. A token for another user never ends the
Mission. The AS gives a
form other than `refresh` only where the client can already exercise
that authorization: through its registered `mission:end`, or through
client authentication under the policy; in the schema case only the
latter, since Alice authorizes no endpoint token. Otherwise the Mission is
`refresh`, or no Mission is created for a registration without
refresh tokens. Creating a Mission grants no scope or grant type, and
withdrawing `mission:end` later stays withdrawn. Rotating a client's
secret disables the old one and keeps the client's ending
authorizations. Withdrawal is the external case's withdrawal set,
checked at renewal. With opaque tokens, an active introspection
response for a Mission that ends within an access token's 60 seconds
carries an `exp` no later than its `expires_at`.

## Boundaries of the evidence

The composed run exercises direct approval, first-response confirmation
and the same enforcement contract. The handoff tests run separate HTTP
endpoints and SQLite journals for exchange and direct grants. Each
Mission in the issuer's database has a recorded client and a renewal
form. A direct grant goes only to the recorded client, and never from
the `none` Mission, which still gets a carrying token by exchange that
expires no later than its subject token. The tests
use illustrative authenticated messages, inject narrowing and ending
between preparation and commitment, race two receivers and reopen
the preparation journal after a lost reply. They refuse to release a prepared
result during an issuer outage and refuse recovery after containment. A recovered decision
binds exactly one prepared result. These are protocol witnesses.
They do not replace a production provider, TLS, a browser ceremony,
durable key management, full PAR reservation or the deployed MAS and
RAS implementation tests.

## Building on the base without our layers

The external case is another specification building on the base. It
uses neither our code nor any member of Mission Intent, the Approval
Ceremony, Commitments or the Binding Profile: the profile case alone
emits those members. One test in `renewal.test.ts` runs it end to end
through the base's extension points: an authorization request
parameter (the signed instruction in a Request Object), a record
member (the input digest kept with the decision), a renewal grant (the
workload assertion) and an ending (withdrawal of the input). Alice
approves each Mission, and the record names her as its approver.
Issuance, renewal and ending by the ending authorization follow the
base. No response, access token claim or introspection `mission`
member carries a member of those layers.
