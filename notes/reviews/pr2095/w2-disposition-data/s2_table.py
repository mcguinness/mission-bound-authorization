import json,os,collections
# Inputs beside this script; the ledger of the worktree WT (the probe ran at 98a24c76f); OUT the table it writes.
S=os.path.dirname(os.path.abspath(__file__))
WT=os.environ.get('WT',os.path.join(S,'..','..','..','..'))
OUT=os.environ.get('OUT',os.path.join(S,'w2-disposition-table.generated.md'))
rows={r['id']:r for r in json.load(open(f'{S}/s2-affected-full.json'))}
m=json.load(open(f'{WT}/conformance-manifest.json'))
byid={r['id']:r for r in m['requirements']}
d1440only=json.load(open(f'{S}/d1440-only.json'))
static=json.load(open(f'{S}/s2-static.json'))
ab={'status-post':'P','dev-status-get':'G','resolver-post':'R','lifecycle-revoke-form':'Lf','lifecycle-revoke-dev':'Ld','lifecycle-client-revoke':'Lc'}
# disposition: code, slice, plan
D={}
def d(ids,code,sl,plan):
    for i in ids.split():
        assert i in rows or i in d1440only or i in static, i
        assert i not in D, i
        D[i]=(code,sl,plan)
# --- revocation-specific: a suspension or completion witness cannot replace them
d('core.revocation.authorized-revoker','RV','2','Cite the record DELETE witnesses: an authorized client-wide DELETE (exclusive control) and operator DELETE end the Mission; a client without the grant, and an operator outside its owners, get the uniform 404. Drop the Lifecycle revoke tests in slice 7.')
d('core.revocation.no-role-entitlement','RV','2','New DELETE test: the Subject\'s own access token (issued to the client for the user) and the Approver\'s credential are each refused at DELETE (no endpoint token, no operator grant), the Mission unchanged; an operator holding the policy ends it. Role alone authorizes nothing.')
d('core.revocation.revoke-by-mission-id','RV','2','Cite the operator DELETE by Mission Identifier with HTTP Basic and no token (independent of token possession), then refresh and exchange refused (lifecycle-revoke-only\'s security-tool case moved to the operator DELETE).')
d('core.revocation.policy-terminated-revoked','RV','2','Keep the scheduled on_expiry=revoke witness (in-process, unchanged per D1441), its observation moved to the owner\'s signed GET; replace the administrator\'s Lifecycle revoke with an operator DELETE, reason revoked.')
d('continuation.invariant.possession-not-evidence continuation.transports.reference-possession-not-evidence','RV','2','Re-vehicle the security-tool case to an operator DELETE by a party holding none of the Mission\'s tokens; refresh and exchange still refuse. The witness stays a revocation.')
d('runtime.state-freshness.high-consequence-requires-active-source','RV','5','The revocation stays: DELETE (operator or client-wide) replaces the Lifecycle client revoke; the PDP observes it through the signed GET within the bound.')
d('status.lifecycle.scheduled-revoke-authorization status.lifecycle.scheduled-resume-refusal-no-change','RV','2','Scheduled on_expiry=revoke is unchanged (D1441): its authorization stays the Lifecycle policy\'s suspend plus its revoke operation, though no direct Lifecycle revoke is served. Only the direct-revoke comparison step in the test moves to DELETE; the refusal witness stays.')
d('status.lifecycle.schedule-revoke-terminated-at','RV','2','The witness stays the scheduled revoke; only the observation moves from the dev GET to the owner\'s signed GET.')
d('status.lifecycle.schedule-no-terminal-change','RV','2','The revoked case is set up with DELETE (a revocation), the completed case with complete; observation by the signed GET.')
# --- signed GET is the Status read surface (the draft defines it)
d('status.read.processing-order status.read.no-state-before-authorization','SG','2','AS fix first: serveRecord refuses a malformed Mission-Nonce or audience (400) before it validates the token, against the draft\'s order (token and scope, then syntax). Then a signed-GET test of the order and an observation rewritten for the GET; the record grant\'s audiences now give step 3 its audience authorization.')
d('status.response.sub-requesting-client','SG','2','Cite record-delegated-status-read: every verified read asserts sub equals the reader (owner and non-owner). Drop the POST and dev GET citations in slice 7.')
d('status.response.authority-hash-disclosure commitments.authority-commitment.resolve-from-record','SG','2','Cite the delegated-read disclosure test (authority_hash equals the recorded anchor for the provenance holder only). Drop status-authority-hash-disclosure\'s Status POST cases in slice 7; its Lifecycle cases stay.')
d('mas.join-disclosure.members mas.join-disclosure.not-to-others mas.join-disclosure.enrollment-roles mas.join-disclosure.pdp-role','SG','2','Extend the delegated-read test with the enrollment cases status-join-disclosure covers (PDP role alone and with PEP, PEP only, another scope, no scope, inherited name, each entry\'s recorded delegation, byte equality for a non-enrollee) and cite it; status-join-disclosure retires with the dev GET in slice 7.')
d('status.errors.rate-limited-retry-after status.mission-status.per-consumer-rate-limit','SG','2','Move mission-status-rate-limit to the signed GET: 429 with Retry-After, retry_after and the nonce, decided before any Mission is read, unauthenticated requests counting against no client.')
d('status.caching.freshness-cap status.operational.bound-sized-to-recovery','SG','2','The tracer reads through the signed GET under a record policy (or the citation is dropped where the other witnesses cover the clause).')
# --- Lifecycle POST stays for suspend, resume, complete, contain: revoke was a vehicle
d('status.lifecycle.acting-party-reflected','V','2','A Lifecycle row: every remaining Lifecycle operation records and reflects its acting party, asserted on suspend and complete. Loss named below: a DELETE records no acting party.')
d('status.lifecycle.base-operation-response status.response.expires-at-required status.response.fresh-until-required status.response.state-required status.response.state-only-no-authority status.response.audience-projection-present','V','2','The signed state-only Lifecycle response is asserted on suspend (or complete) instead of revoke; same members.')
d('status.response.state-only-aud','V','2','Lifecycle response re-vehicled to suspend; the Status read case moves to the signed GET (state-only aud is the reader).')
d('status.lifecycle.authorization-precedes-replay status.lifecycle.authorization-required status.lifecycle.direct-client-grant status.lifecycle.per-mission-authorization status.lifecycle.processing-order status.lifecycle.repeated-auth-parameter status.lifecycle.stale-version-precedence status.lifecycle.stale-version-refusal status.lifecycle.unauthorized-not-found status.lifecycle.schedule-incomplete-pair-invalid','V','2','Lifecycle endpoint semantics, unchanged: the tests use suspend or complete where they used revoke. per-mission-authorization keeps its schedule case (RV above).')
d('status.idempotency.idempotent-success','V','2','complete on a completed Mission (state and reason equal) replaces revoke on a revoked one. The base\'s DELETE on an ended Mission (204) is witnessed separately under base.management.end-once.')
d('status.idempotency.pre-dedup-refusal-no-nonce status.idempotency.transient-not-replayed status.discharge.nonce-conflict-refusal status.discharge.nonce-replay control-plane.consistency.fresh-observation control-plane.consistency.serialization','V','2','Same assertions on suspend or complete.')
d('status.idempotency.reason-aware-conflict','V','2','The Mission is revoked by DELETE, then Lifecycle complete is 409 conflict and a second DELETE is 204; complete on a completed Mission is idempotent. The byte-for-byte revoke replay moves to complete.')
d('status.errors.nonce-echo','V','2','Lifecycle error cases on suspend or complete; the Status read cases move to the signed GET (error bodies echo a well-formed Mission-Nonce).')
d('status.auth.invalid-client','V','2','The draft scopes this to Lifecycle POST and operations adopting its authentication: cite the Lifecycle endpoint\'s invalid_client test; the Status POST case retires.')
d('status.auth.client-assertion-typ status.auth.client-no-shared-secret','V','3','The console test authenticates a suspension; drop its revoke step (slice 3 or 7).')
d('status.discharge.terminal-noop status.discharge.validation-order-before-terminal-noop status.discharge.signed-result-binding','V','2','The text lists `revoked` among the terminal reasons, so the revoked case keeps a revocation: the Mission is ended by an in-process revoke (reason revoked) instead of the dev Lifecycle route; the discharge read moves off the dev GET.')
d('commitments.entry-commitment.bind-mission commitments.entry-commitment.construction','V','2','The discharge test reads the result through the signed GET (or the discharge response itself) instead of the dev GET; same assertions.')
d('status.discharge.receipt-aud-nonce status.discharge.receipt-consumer-authorized-signer status.discharge.receipt-consumer-verification status.discharge.receipt-signed-under-status-key status.discharge.replay-echoes-current-form status.discharge.selector-retention','V','2','The step showing the caller lacks Status read rights uses the signed GET\'s uniform 404 (or the configuration) instead of the dev GET; the receipt assertions are unchanged.')
d('status.lifecycle.schedule-applied-at-deadline status.lifecycle.schedule-deadline-governs status.lifecycle.schedule-expiry-governs status.lifecycle.schedule-late-delivery-expiry status.lifecycle.schedule-reported status.lifecycle.schedule-superseded-never-fires','V','2','suspension-schedule observes through the owner\'s signed GET (its server adopts a record policy) instead of the dev GET; a manual race uses complete or DELETE. Scheduled revoke itself is unchanged.')
d('device-authorization.outcomes.unredeemed-approved-session','V','2','Observation by the signed GET (or introspection) instead of the dev GET.')
d('core.revocation.subject-deprovisioned-terminates runtime.authority-dependency.reconciliation-lag-refuses','V','5','The reconciler test reads Status through the signed GET (the Status read beside a refused decision stays part of the assertion).')
d('authzen.pdp-request.consistency-state-active-and-pdp-precedence runtime.compound-actions.commit-reevaluates-state','V','6','The AS-native stack ends the Mission by DELETE under its record policy instead of the Lifecycle client revoke (D332 change, slice 6); the PDP refusal is unchanged.')
# --- consumers move with the resolver
for i,r in rows.items():
    routes={x for _,_,rs in r['hit'] for x in rs}
    if i not in D and (routes<={'resolver-post'} or (r['role'] in ('PDP','verifier','RS','PEP','Controller','client') and 'resolver-post' in routes)):
        D[i]=('C5','5','The resolver and its compositions move to the signed GET; the tests keep their assertions and migrate in place.')
d('status.lifecycle.commit-before-acknowledge','V','2','Both crash-restart tests revoke in a child process, which the probe cannot see: re-vehicle to suspend or complete.')
d('status.lifecycle.endpoint-advertised status.lifecycle.unserved-operation-refused status.metadata.lifecycle-assertion-algs status.metadata.signing-algs-advertised','V','7','Cited only through lifecycle-revoke-only, which retires with the revoke-only class (F): re-witness on a composition serving suspend or complete before the file goes.')
d('signals.discharge.advertise-max-stale','V','2','The tracer test also asserts mission_bound_authorization_supported true: keep the mission_max_stale_seconds assertion, and drop or invert the flag assertion if the tracer server adopts a record policy.')
d('device-authorization.conformance.as-advertises','V','2','Asserts mission_bound_authorization_supported true: unaffected unless the device test server adopts a record policy to replace its dev GET observation.')
for i in static:
    if i not in D and i not in rows and i not in d1440only:
        D[i]=('K','-','Cites a test asserting mission_status_endpoint or mission_bound_authorization_supported absent under the record policy; the absence stays true.')
for i in d1440only:
    if i not in D:
        D[i]=('K','-','No cited test reaches a retiring route at runtime (probe), asserts the retiring metadata, or lives in a retiring file.')
missing=[i for i in list(rows)+d1440only+list(static) if i not in D]
assert not missing, missing
# render
legend='''| Code | Meaning |
|---|---|
| RV | The requirement is about revocation: the replacement witness is a revocation (record `DELETE`, or the unchanged scheduled `on_expiry=revoke`), never a suspension or completion (D1441). |
| SG | The Status draft defines the read as the signed GET: re-witness on it. |
| V | The retiring route is a vehicle: same assertions on `suspend`, `complete`, `DELETE` or the signed GET. |
| C5 | A consumer row: the test migrates with the PDP resolver and its compositions (slice 5). |
| K | Unaffected: no cited test reaches a retiring route at runtime or lives in a retiring file, and any retiring metadata it asserts is asserted absent, which stays true. |
'''
lines=['# W2 route retirement: per-row disposition table (D1441)','',
'Rows whose cited tests reach a retiring route: the Status POST (P), the development Status GET (G), the PDP resolver\'s Status POST (R), the Lifecycle `revoke` on the form route (Lf) or the development route (Ld), or the lifecycle console\'s `revoke` (Lc). Method: those routes were instrumented and the full suite run (582 files, 9,745 tests passed) at `98a24c76f`, each hit logged with its test name; 105 rows cite such a test. The probe cannot see a server in a child process, so a static pass adds the rows citing a test that revokes in a child process (lifecycle-crash-restart, mas-pilot-launcher), a test in a file that retires whole (lifecycle-revoke-only), or a test asserting `mission_status_endpoint` or `mission_bound_authorization_supported`. D1440\'s 78 came from a 14-file query; 57 of them are among the 105. Sole: the row cites no other test.','',legend,'',
'| Row | Cov. | Role | Routes | Retiring tests | Sole | Code | Slice | Plan |','|---|---|---|---|---|---|---|---|---|']
order={'RV':0,'SG':1,'V':2,'C5':3,'K':4}
for i in sorted(D,key=lambda i:(order[D[i][0]],i)):
    code,sl,plan=D[i]
    r=rows.get(i); b=byid[i]
    if r:
        routes='+'.join(sorted({ab[x] for _,_,rs in r['hit'] for x in rs}))
        tests='; '.join(f"{os.path.basename(f).replace('.test.ts','')}: {n.split(' > ')[-1][:70]}" for f,n,_ in r['hit'])
        sole='yes' if not r['other'] else ''
    elif i in static:
        routes='static'; tests='; '.join(f"{f}: {t[:60]} ({w})" for f,t,w in static[i]); sole=''
    else:
        routes='-'; tests='-'; sole=''
    lines.append(f"| `{i}` | {b['coverage']} | {b['role']} | {routes} | {tests.replace('|','/')} | {sole} | {code} | {sl} | {plan.replace('|','/')} |")
c=collections.Counter(v[0] for v in D.values())
lines+=['',f"Totals: {len(D)} rows. "+', '.join(f'{k} {c[k]}' for k in ['RV','SG','V','C5','K'])+'.','',
'## For the independent authorization and disclosure review (before deletion)','',
'1. **A revocation\'s acting party.** The Lifecycle `revoke` recorded its acting party in the retained signed response (`sub`). A record `DELETE` records none; the base says the response does not establish which request ended a Mission. After deletion no record names who revoked. Proposed: name the loss, or record the authenticated party on the transition without changing the response.',
'2. **Two policies govern revocation.** A scheduled `on_expiry=revoke` is authorized by the Lifecycle policy\'s `suspend` plus its `revoke` operation (unchanged, D1441), while a direct revocation is authorized by the record policy (`mission:end` with exclusive control, or an operator). A caller can schedule a revocation it could not perform directly, and the reverse.',
'3. **Processing order.** The record route validates `Mission-Nonce` and `Mission-Audience` before the token, so a request with neither credential nor valid syntax gets 400 where the Status draft orders token and scope first (401 or 403). Fixed in slice 2 with its test.',
'4. **Owner disclosure (fixed in `7e3173025`).** The owner\'s signed read applied no disclosure rule; it now takes the same callback as the non-owner read, compared with the POST.','']
open(OUT,'w').write('\n'.join(lines))
print(len(D),c)
