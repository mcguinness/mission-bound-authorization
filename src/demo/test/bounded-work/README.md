# Bounded work interoperability exercise

From `src`, run `pnpm exec vitest run demo/test/bounded-work`.
The servers use temporary loopback ports and test credentials. Each
test supplies its own issuer, resource identifier, public key and clock.
Every test starts at one fixed instant and passes it to each JWT
verification. No clock change affects the host. The independent client
and payment server use the HTTP contract and public keys. Neither
imports the AS's comparison, record, lifecycle or family code, and
`scripts/test-family-manifest.mjs` checks those imports. The test
harness starts the processes' listeners and controls time and failure
injection.

## Payment type and trust

The type `https://pay.example/types/fixed` is a closed RAR entry.
It authorizes one operation at a time. Its fields are `type`, one
`locations` URI, `actions: ["pay"]`, merchant `shop`, currency `USD`
and a positive safe integer `max_minor` in cents. Only the integer can
decrease. No aggregation, coercion or conversion applies. In the schema
case the AS binds its assigned `work_id` to exactly one Mission and
returns it outside the entry. The RS compares the task reference with
the authenticated value. A different or missing reference fails.

The client is confidential. The test approval channel authenticates
Alice directly, or her manager in the schema case. Opening a pushed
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
callback. JWTs use an ephemeral Ed25519 key. The resource uses a
60-second maximum, zero skew and either per-operation introspection
or local validation. Its challenges carry `resource_metadata`. The
deployment classifies the resource as Mission-governed, so the AS
issues no ordinary token for it. A test clears that classification
only to mint a credential issued before it. A labelled hook rewrites
the first token response to inject a downgrade. These choices and the
sample type are public fixture parameters.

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
| POST /pay with no token, a bad token, an excess amount, or after a reported ending | A challenge without an error code, `invalid_token`, 403 `insufficient_scope`, and `invalid_token` with `mission_error`, which outranks the amount check. |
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
| Resource | JWT and introspection checks enforce audience, amount, deadline and earlier knowledge, with the base's challenges | Schema rejects the wrong task even if the charge would fit |
| Reader and operator | Read and end need `mission:read` and `mission:end` and a per-Mission grant. Ending W1 preserves W2 | Signed GET after DELETE proves current state and first reason. It cannot attribute the ending to that DELETE |
| Auditor | A protected lookup links a credential digest to one issuer and approval | Retention and cross-organization verification remain deployment choices |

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

Two concurrent approvals run through narrowing and withdrawal under
both local and introspected validation. The AS checks a strict payment
ceiling, rejects repeated input instances and checks withdrawal by
instance or mandate at issuance. The ordinary base deployment rejects
the extra input. `intent-token.test.ts` also exercises provenance and
confirmation failures. This example uses fixed trust and a local
withdrawal set. It does not implement a general Intent Token issuer,
Pattern A, delegated inputs or cumulative limits across instances.

## Renewal forms and the workload grant

`renewal.test.ts` exercises the `grant` and `none` forms. The Mission
clients `agent`, `worker`, `peer` and `kiosk` are confidential. Each
has a configured form, `refresh` unless a test sets another. The AS
fixes the form when approval creates the Mission, so a later
configuration change leaves it unchanged. The Mission Record does not
show it. The first token response of a `grant` or `none` Mission
carries no refresh token. Both forms use the same PAR, approval and
code redemption. The base allows only `refresh` or `none` on the
authorization code path, so a `grant` Mission here is a fixture
creation path that reuses the code transport. It does not witness the
code path's form.

A test Workload Identity Provider, `https://wip.example`, signs
renewal assertions with its own ES256 key and JOSE `typ`
`example-workload-grant+jwt`. The assertion is shaped like a workload
authorization grant but is not one: it carries the base's `mission`
claim (`id`, `issuer`) as its selector. Its other claims are `iss`,
`sub` (the agent identifier), `aud` (the AS issuer), `iat`, `exp` at
most 60 seconds later, and `jti`. It is presented at the token
endpoint as an RFC 7523 JWT bearer assertion, without client
authentication. Fixture configuration maps the issuer-qualified pair
(`iss`, `sub`) to a Mission client, so no agent needs its own
registration. At creation a `grant` Mission records that client as the
party that may renew it. A renewal checks the signature, `typ`,
issuer, audience, lifetime, an unused `jti`, the mapping and the
Mission's renewal authorization. Any failure, including an unknown
Mission, is `invalid_grant` with no Mission member. Only then does an
ended Mission get `mission_error`. A renewal stays within the Approved
Authority, carries no refresh token and consumes its `jti` only when
it issues. The assertion is a bearer credential: the fixture adds no
holder binding.

At creation of a `grant` or `none` Mission the AS records an ending
authorization to the Mission's client for that Mission alone. The client uses
it at the Mission Record endpoint with client authentication or a
client credentials token carrying `mission:end`. A client flagged as
sharing its credentials among users ends the Mission only with an
endpoint token issued to it for the Mission's resource owner. It
obtains one through PAR with the endpoint as `resource` and
`scope=mission:end`, the user's approval and code redemption. The test
users are Alice and Bob. Withdrawal is the external case's withdrawal
set, checked at renewal. The fixture does not model `mission_refused`
or an AS that declines a form its client cannot end.

## Boundaries of the evidence

The composed run exercises direct approval, first-response confirmation
and the same enforcement contract. The handoff tests run separate HTTP
endpoints and SQLite journals for exchange and direct grants. They
use illustrative authenticated messages, inject narrowing and ending
between preparation and commitment, race two receivers and reopen
the preparation journal after a lost reply. They refuse to release a prepared
result during an issuer outage and refuse recovery after containment. A recovered decision
binds exactly one prepared result. These are protocol witnesses.
They do not replace a production provider, TLS, a browser ceremony,
durable key management, full PAR reservation or the deployed MAS and
RAS implementation tests.
