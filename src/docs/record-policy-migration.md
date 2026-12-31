# Record policy adoption, per composition

A composition moves to the Mission Record endpoint by adopting a record policy
(`missionRecords`) whole: the policy's effects on grants, Mission requests,
metadata, reads, revocation and the legacy routes all apply together, and none
is split out (D1441 B). Enabling a grant at the server never adds it to a
client's registration. Each composition's matrix records what changes, and
the named test asserts each row in the composition as configured.

Revocation by a caller that read a signed Lifecycle response becomes a record
`DELETE` followed by evidence read under its own authorization
(`demo/src/revocation-evidence.ts`, D1441 C). The `DELETE` and the read are
separate outcomes; a failed read never turns a confirmed ending into a
reported failure; the operator's HTTP Basic credential authorizes revocation
and nothing else; and a signed observation does not establish which request
ended the Mission.

| `DELETE` | Signed `GET` | Interpretation |
|---|---|---|
| 204 | verified, terminated | ending confirmed with signed evidence |
| 204 | unavailable | ending confirmed, signed evidence unavailable |
| 204 | unauthorized | ending confirmed, caller lacks evidence authorization |
| 412 | any | conditional revocation refused; obtain fresh state |
| response lost | verified, terminated | ending established, initiating request unconfirmed |

A scheduled `on_expiry=revoke` is held to the record `DELETE`'s authorization
for that Mission beside the `suspend` that arms it (D1460).

A signed read at the record endpoint gives each caller what its configured
grants authorize for that Mission. Ownership of the Mission authorizes its
signed state and nothing more (D1460 R-F1). Requiring the Status read grant
beside each disclosure privilege is this reference deployment's disclosure
policy, a restriction the Status draft permits a deployment to impose
(D1463). "Status read" below is the
`mission_status` grant in `lifecycleClientGrants` together with that grant's
`missions` coverage of the Mission, where one is configured.

| Response or member | The Mission's own client | Any other client |
|---|---|---|
| Signed state, no `Mission-Audience` | record grant `mission:read` | record grant `mission:read` and Status read |
| An audience's projection (`authorization_details`) | record grant `mission:read` listing the audience, and Status read | the same |
| `authority_hash`, on the Status surfaces | Status read and the `provenance` disclosure privilege | the same |
| `mission.subject`, `mission.client_id` (join) | an authorized projection and PDP enrollment for that audience | the same |
| JSON record | record grant `mission:read` | never |
| `DELETE` | record grant `mission:end` with exclusive control and, for a Mission that does not renew by refresh tokens, a recorded client-wide ending authorization naming the client | never; a record operator whose `owners` list the Mission's client ends it by HTTP Basic |

The table governs the record endpoint and the Status surfaces (the signed
read, the Lifecycle confirmation and a discharge's envelope). Two companion
surfaces carry `authority_hash` under their own drafts, outside this policy
(D1478 K4): a Join Assertion, where the MAS includes it as the audit anchor
the authority-server draft permits, and the `parent` member of a Child
Mission's record, which the child-delegation draft requires, as returned at
the child's creation, its recovery and Carryover retrieval.

A read the policy does not authorize, and an audience's projection it does not
authorize, get the 404 an unknown identifier gets. At the signed read, the
Lifecycle confirmation and a non-forwarded discharge's envelope, a disclosure
privilege without Status read covering the Mission discloses nothing (D1463);
each operation keeps its own authorization. A forwarded discharge answers with the
replacement's signed Status only to a caller whose Status read covers the
replacement, and with a Discharge Receipt otherwise.

## Without a record policy (W2 slice 7)

The reference AS serves no Mission Status endpoint (`POST /mission/status`),
no development Status `GET` (`/missions/{id}/status`) and no Lifecycle
`revoke`, whatever its configuration (D1441). Both Status routes answer 404,
and discovery advertises no `mission_status_endpoint` or its authentication
members. `revoke` is refused 400 `invalid_request` ("operation revoke is not
supported") on the Lifecycle form and development routes, before any Mission
is read. A composition without a record policy therefore has no signed Mission
Status read over HTTP and arms no `on_expiry=revoke` schedule. Its Missions
end by expiry, by `complete` where `lifecycle-extended` is enabled, or by the
RFC 7009 revocation of the Mission's refresh token where that endpoint is
served. A consumer's resolver refuses an issuer that declares no signed
Mission Status, one advertising only `mission_status_endpoint` included.
Witnesses: `services/authorization-server/test/retired-routes.test.ts` and
`services/pdp/test/mission-status-issuer.test.ts`.

The per-composition matrices below record each composition's adoption of the
policy. Their "Before" column is the state each slice started from.

## Shared demo composition (W2 slice 3)

`composeStack({ withAuthServer: true })` without the `as-native` target:
`pnpm exhibit`, `pnpm demo:serve`, `pnpm agent` and the stack tests. The
`as-native` target follows in its own section.

The policy: `ap-agent` reads its own Missions with `mission:read`; one record
operator, `demo-record-operator`, ends Missions whose client is `ap-agent`.
Witness: `demo/test/shared-demo-record-policy.test.ts`.

| Area | Before | After |
|---|---|---|
| Grants and registrations | Client credentials off at the server. Registrations unchanged by the policy. | Client credentials on, for the record endpoint only: `ap-agent`'s registration already lists it and takes a 300-second bearer token with `mission:read`; any other resource is refused `invalid_target`; a registered client whose registration does not list the grant (the lifecycle console) is refused it; the operator's credential obtains no token. No registration changes. |
| Mission requests | `mission_expires_in` optional beside `authorization_details`; a lifetime needs a Mission Intent. | Required beside `authorization_details` (`invalid_request` without it), outside device authorization. The demo client always sends it. The Mission Intent requirement is unchanged: a lifetime without an Intent is still refused. |
| Discovery | `mission_bound_authorization_supported`; `mission_status_endpoint` with its authentication methods and algorithms; the Lifecycle endpoint. | `mission_record_endpoint`, `mission_status_supported`, the Lifecycle endpoint and the record endpoint's protected resource metadata. `mission_bound_authorization_supported` and `mission_status_endpoint` withdrawn. No Mission request member before or after: with every capability enabled the assembly is not a verified configuration, so the demo client reaches it in legacy mode (`MISSION_LEGACY_ISSUERS`). |
| Record and Status access | The Status POST for Status clients; the development Status GET for service-token principals holding the status read (`svc:console`). | The record endpoint: `ap-agent` reads its own Missions as JSON or the signed representation with its endpoint token. No other client reads. The PDP reads in process, unchanged. |
| Revocation authorization | The Lifecycle `revoke` by the lifecycle console, and on the development route by a service-token principal. | The record `DELETE` by `demo-record-operator` for `ap-agent`'s Missions. `ap-agent`'s own token lacks `mission:end` (403 `insufficient_scope`). The console BFF sends `revoke` to this `DELETE` and reads its signed evidence, and sends `suspend`, `resume` and `complete` to the Lifecycle endpoint; it transitions nothing in process (D1460 C-F1). |
| Legacy routes | Served. | The Status POST and the development Status GET answer 404, the published development token included; the Lifecycle `revoke` at the Lifecycle endpoint answers 400 `invalid_request`. The other Lifecycle operations stay at the Lifecycle endpoint under the registered Lifecycle console (`suspend`, `resume` and `complete` asserted). The composition loads no shipped development principal (D1466) and serves no development Lifecycle route (D1468): `suspend`, `resume`, `complete`, `contain` and `discharge` there under the published `dev-service-token` answer 404, each Mission unchanged, and the operator's administrative routes take a token the composition generates and registers with no operational grant. |
| Consumers | The exhibit's step 10e revoked through the development Lifecycle route and printed the signed response. | The exhibit ends the successor with the operator's `DELETE`, then `ap-agent` reads its signed representation and the exhibit prints the table's interpretation. |

## MAS pilot (W2 slice 4)

`buildPilotMas` (`demo/src/mas-pilot/mas-as.ts`): the MAS of both pilot
topologies, `pnpm mas-pilot` and `pnpm mas-pilot:separated`
(`mas-serve.ts`). The separated PDP's resolver moves to the signed `GET`; the
separated AS-native configuration follows in its own section.

The policy: `ap-agent` reads its own Missions with `mission:read`; each
Status client registered with a record grant (the PDP) reads with
`mission:read` for the audiences that grant lists; one record operator,
`mas-pilot-record-operator`, ends Missions whose client is `ap-agent`. No
grant carries `mission:end`. The PDP's registration change is explicit
(D1441 B, D1447): `newStatusClientKey(id, { recordRead })`, or `grant_types`
and `record` in `MAS_PILOT_STATUS_CLIENTS`.
Witness: `demo/test/mas-pilot-record-policy.test.ts`.

| Area | Before | After |
|---|---|---|
| Grants and registrations | Client credentials off at the server. The PDP's registration lists no grant type; it reads by its `mission_status` grant. | Client credentials on, for the record endpoint only. The PDP's registration lists `client_credentials` and its record grant is `mission:read` for its enforcement scope: asked for `mission:end` too, it is granted `mission:read` alone, with no refresh token; any other resource is refused `invalid_target`. A Status client whose registration lists no `client_credentials`, and the Lifecycle client, are refused the grant; a record grant for a registration that does not list it refuses the MAS's start; `MAS_PILOT_STATUS_CLIENTS` refuses any other grant type and a record grant without audiences. `ap-agent` takes its token; the operator's credential obtains none. |
| Mission requests | `mission_expires_in` optional beside `authorization_details`; a lifetime needs a Mission Intent. | Required beside `authorization_details` (`invalid_request` without it). The console's approval sends it with an Intent. The Mission Intent requirement is unchanged. |
| Discovery | `mission_bound_authorization_supported`; `mission_status_endpoint` with its authentication methods and algorithms; the Lifecycle endpoint. | `mission_record_endpoint`, `mission_status_supported`, `mission_status_signing_alg_values_supported` and the Lifecycle endpoint, from which the resolver selects the signed `GET`. `mission_bound_authorization_supported` and `mission_status_endpoint` withdrawn. No Mission request member before or after (legacy mode). |
| Record and Status access | The Status `POST` for each registered Status client: Join Disclosure for the PDP's enrolled scope, `authority_hash` for its `provenance` privilege. | The PDP reads another client's Mission only as the signed representation, with its endpoint token: Join Disclosure (`subject`, `client_id`) for an audience it is enrolled for and none without an audience; `authority_hash` by its `provenance` privilege. An unenrolled reader without the privilege reads neither. An audience outside its record grant, the JSON record and an unknown Mission get 404; its `DELETE` gets 403 `insufficient_scope`. `ap-agent` reads its own Missions as JSON. |
| Revocation authorization | The console's Lifecycle `revoke` as the Lifecycle client. | The record `DELETE` by `mas-pilot-record-operator` (HTTP Basic, its secret generated at start; `mas-serve.ts` reads `MAS_PILOT_RECORD_OPERATOR_SECRET`, which `startMasProcess` sets from its option, as the separated pilot test does; the `pnpm mas-pilot` launcher neither passes one nor forwards the variable) for `ap-agent`'s Missions; the console then reads evidence as `ap-agent` and reports the table's interpretation, answering 200 for a confirmed ending though its evidence reader is refused. The operator's credential reads nothing (401). Containment stays at the Lifecycle endpoint. |
| Legacy routes | Served. | The Status `POST` answers 404, to the PDP's own request included; the Lifecycle `revoke` answers 400 `invalid_request` on the form route. The development Lifecycle route is not served (D1468) and answers 404 to the approval service's service token. That token holds no status read, and the development Status `GET` answers such a caller as it answers an unknown Mission, so this test does not assert that route's retirement (the shared demo's test asserts it). The MAS loads no shipped development principal (D1466): `suspend`, `resume`, `complete`, `contain` and `discharge` at the development Lifecycle route under the published `dev-service-token` answer 404, the Mission's signed state unchanged. The separated pilot's test contains a Mission through the MAS operator console, which sends `contain` to the Lifecycle endpoint under the registered Lifecycle console. |
| Consumers | The separated PDP's resolver read the Status `POST`; the console and the tests revoked through the Lifecycle endpoint. | The resolver reads by the signed `GET` only and never falls back to the `POST`; the separated composition refuses a MAS advertising no signed Mission Status, a legacy `mission_status_endpoint` included. The launcher registers the PDP with its record grant. The separated, Join Assertion and launcher tests read and revoke at the record endpoint. |

## Separated AS-native configuration (W2 slice 5)

`buildSeparatedAs` (`demo/src/as-native-separated/as-server.ts`), started
as its own process by `as-serve.ts`: the AS of `config/as-native-separated.json`.
The PDP's resolver reads by the signed `GET`, as the MAS pilot's does.

The policy: `ap-agent` reads its own Missions with `mission:read`; each
Status client registered with a record grant (the PDP) reads with
`mission:read` for the audiences that grant lists; one record operator,
`as-native-separated-record-operator`, ends Missions whose client is
`ap-agent`. No grant carries `mission:end`. The PDP's registration change is
explicit: `as-serve.ts` refuses a PDP client in
`AS_NATIVE_SEPARATED_STATUS_CLIENTS` without a record grant and
`client_credentials`. Witnesses: `demo/test/as-native-separated.test.ts` (the
record-policy cases, and the PDP's reads and revocations throughout) and
`services/authorization-server/test/mission-status-resolver-as.test.ts`.

| Area | Before | After |
|---|---|---|
| Grants and registrations | Client credentials off at the server. The PDP's registration lists no grant type; it reads by its `mission_status` grant. | Client credentials on, for the record endpoint only. The PDP's registration lists `client_credentials` and its record grant is `mission:read` for its audience: asked for `mission:end` too, it is granted `mission:read` alone, with no refresh token; any other resource is refused `invalid_target`. A Status client whose registration lists no `client_credentials` is refused the grant; `ap-agent` takes its token; the operator's credential obtains none. Its `mission_status` grant and `provenance` privilege are unchanged and still decide which Missions it reads and what it is disclosed. The AS process refuses to start with a PDP client lacking the record grant or `client_credentials`, or an operator secret under 32 characters. |
| Mission requests | `mission_expires_in` optional beside `authorization_details`; a lifetime needs a Mission Intent. | Required beside `authorization_details` (`invalid_request` without it). The approval flow sends it with an Intent. The Mission Intent requirement is unchanged. |
| Discovery | `mission_bound_authorization_supported`; `mission_status_endpoint` with its authentication methods and algorithms; the Lifecycle endpoint. | `mission_record_endpoint`, `mission_status_supported` and `mission_status_signing_alg_values_supported`, from which the resolver selects the signed `GET`. No Lifecycle endpoint: the capability set has no Lifecycle operation, and the record `DELETE` revokes. The RFC 7009 `revocation_endpoint`, which the policy serves though `token-revocation` is off. `mission_bound_authorization_supported` and `mission_status_endpoint` withdrawn. No Mission request member before or after (legacy mode). |
| Record and Status access | The Status `POST` for each registered Status client, `authority_hash` for its `provenance` privilege. | The PDP reads another client's Mission only as the signed representation, with its endpoint token, `authority_hash` by its `provenance` privilege. An audience outside its record grant, the JSON record and an unknown Mission get 404; its `DELETE` gets 403 `insufficient_scope`. `ap-agent` reads its own Missions as JSON. |
| Revocation authorization | The Lifecycle `revoke` by the Lifecycle console. | The record `DELETE` by `as-native-separated-record-operator` (HTTP Basic, `AS_NATIVE_SEPARATED_RECORD_OPERATOR_SECRET`, at least 32 characters) for `ap-agent`'s Missions. The operator's credential reads nothing (401). No Lifecycle console is registered (slice 6). |
| Legacy routes | Served. | The Status `POST` answers 404, to the PDP's own request included; a `revoke` sent to the Lifecycle route answers 404. The development Status `GET` answers 404 to the published development token, and so does the development Lifecycle route, which the record policy does not serve (D1468); the Mission stays active. |
| Consumers | The PDP's resolver read the Status `POST`; the tests revoked through the Lifecycle endpoint. | The resolver reads by the signed `GET` only; the composition refuses an AS advertising no signed Mission Status, a legacy `mission_status_endpoint` included, before it opens a listener. A relocated read keeps its endpoint token requested for the advertised record endpoint, and each relayed case asserts that its read reached the AS. |

## AS-native target (W2 slice 6)

`composeStack({ target: "as-native" })`, which `pnpm as-native` launches
(`demo/src/as-native.ts`). Revoke was the target's only Lifecycle operation,
so its capability set enables none (D332, as slice 6 amends it) and no
Lifecycle console is registered. The PDP reads the kernel in process,
so no resolver changes.

The policy: `ap-agent` reads its own Missions with `mission:read`; one record
operator, `as-native-record-operator`, ends Missions whose client is
`ap-agent`. No grant carries `mission:end`.

**Breaking launcher change.** `pnpm as-native` refuses to start, before
anything connects, without `MISSION_RECORD_OPERATOR_SECRET` (at least 32
characters), and generates no default. A launch configuration that predates
this slice must set it; the refusal stays (D1458).
Witness: `demo/test/as-native-stack.test.ts` (the record-policy cases, the
capability and disabled-surface cases, the revocation cases and the launcher
cases).

| Area | Before | After |
|---|---|---|
| Grants and registrations | Client credentials off at the server. | Client credentials on, for the record endpoint only: `ap-agent`'s registration already lists it and takes a 300-second bearer token, `mission:read` alone though it asks for `mission:end` too, with no refresh token; any other resource is refused `invalid_target`; the operator's credential obtains none. No registration changes. |
| Mission requests | `mission_expires_in` optional beside `authorization_details`. | Required beside `authorization_details` (`invalid_request` without it). The demo client always sends it. |
| Discovery | `mission_bound_authorization_supported`, the Lifecycle endpoint with its authentication methods and algorithms, and `mission_status_signing_alg_values_supported`, in the OpenID configuration only. | `mission_record_endpoint`, client credentials in `grant_types_supported`, and the RFC 7009 `revocation_endpoint`, which the policy serves though `token-revocation` is off. The Lifecycle members, `mission_status_signing_alg_values_supported` and `mission_bound_authorization_supported` withdrawn. RFC 8414 metadata carries the same surface as the OpenID configuration. No `mission_status_supported` (no `status` capability) and no Mission request member before or after (legacy mode). |
| Record access | None over HTTP; the PDP reads in process. | `ap-agent` reads its own Missions as JSON with its endpoint token. The operator's credential reads nothing (401). The PDP reads in process, unchanged. |
| Revocation authorization | The Lifecycle `revoke` by the Lifecycle console, and on the development route by a service-token principal. | The record `DELETE` by `as-native-record-operator` (HTTP Basic) for `ap-agent`'s Missions. `pnpm as-native` requires its secret, `MISSION_RECORD_OPERATOR_SECRET`, at least 32 characters, and prints the operator's identifier, never the secret. `ap-agent`'s endpoint token lacks `mission:end` (403 `insufficient_scope`). At the RFC 7009 endpoint, `ap-agent`'s structured access token is refused `unsupported_token_type` and the Mission stays active; revoking its refresh token ends the Mission. |
| Legacy routes | The Lifecycle endpoint served `revoke` only; the development Status `GET` was not served (`status` off). | The Lifecycle endpoint answers 404 and is not advertised; the development Lifecycle `revoke` answers 400 `invalid_request` (not supported) and the Mission stays active; `suspend`, `resume`, `complete`, `contain` and `discharge` stay refused as not enabled. |
| Consumers | The stack tests revoked through the Lifecycle console. | The stack tests revoke with the operator's `DELETE`; the PDP's next decision refuses `mission_inactive`, unchanged. The separated configuration (slice 5) registers no Lifecycle console either. |
