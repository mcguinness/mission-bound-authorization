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

Scheduled `on_expiry=revoke` is unchanged in every composition.

## Shared demo composition (W2 slice 3)

`composeStack({ withAuthServer: true })` without the `as-native` target:
`pnpm exhibit`, `pnpm demo:serve`, `pnpm agent` and the stack tests. The
`as-native` target keeps its configuration until its own slice (D332).

The policy: `ap-agent` reads its own Missions with `mission:read`; one record
operator, `demo-record-operator`, ends Missions whose client is `ap-agent`.
Witness: `demo/test/shared-demo-record-policy.test.ts`.

| Area | Before | After |
|---|---|---|
| Grants and registrations | Client credentials off at the server. Registrations unchanged by the policy. | Client credentials on, for the record endpoint only: `ap-agent`'s registration already lists it and takes a 300-second bearer token with `mission:read`; any other resource is refused `invalid_target`; a registered client whose registration does not list the grant (the lifecycle console) is refused it; the operator's credential obtains no token. No registration changes. |
| Mission requests | `mission_expires_in` optional beside `authorization_details`; a lifetime needs a Mission Intent. | Required beside `authorization_details` (`invalid_request` without it), outside device authorization. The demo client always sends it. The Mission Intent requirement is unchanged: a lifetime without an Intent is still refused. |
| Discovery | `mission_bound_authorization_supported`; `mission_status_endpoint` with its authentication methods and algorithms; the Lifecycle endpoint. | `mission_record_endpoint`, `mission_status_supported`, the Lifecycle endpoint and the record endpoint's protected resource metadata. `mission_bound_authorization_supported` and `mission_status_endpoint` withdrawn. No Mission request member before or after: with every capability enabled the assembly is not a verified configuration, so the demo client reaches it in legacy mode (`MISSION_LEGACY_ISSUERS`). |
| Record and Status access | The Status POST for Status clients; the development Status GET for service-token principals holding the status read (`svc:console`). | The record endpoint: `ap-agent` reads its own Missions as JSON or the signed representation with its endpoint token. No other client reads. The PDP reads in process, unchanged. |
| Revocation authorization | The Lifecycle `revoke` by the lifecycle console, and on the development route by a service-token principal. | The record `DELETE` by `demo-record-operator` for `ap-agent`'s Missions. `ap-agent`'s own token lacks `mission:end` (403 `insufficient_scope`). The console BFF's in-process transitions are unchanged. |
| Legacy routes | Served. | The Status POST and the development Status GET answer 404, `svc:console` included; the Lifecycle `revoke` on the form and development routes answers 400 `invalid_request`. The other Lifecycle operations stay (`suspend`, `resume` and `complete` asserted). |
| Consumers | The exhibit's step 10e revoked through the development Lifecycle route and printed the signed response. | The exhibit ends the successor with the operator's `DELETE`, then `ap-agent` reads its signed representation and the exhibit prints the table's interpretation. |
