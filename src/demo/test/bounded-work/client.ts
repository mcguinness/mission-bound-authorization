// The independent Mission client. It knows the authorization server through
// its metadata and the HTTP contract, the resource through its URL, and its own
// credentials. It imports no authorization server, resource or reference code:
// `scripts/test-family-manifest.mjs` holds it to the servers' shared imports.
// The approval channel at `/authorize`, where a test user decides, is not part
// of the client, and neither are the requests a test forges to probe a server.
import { createHash, randomBytes } from 'node:crypto';

export const access = 'urn:ietf:params:oauth:token-type:access_token';
export const exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const digest = (text: string) => createHash('sha256').update(text).digest('base64url');
export const basic = (who: string, secret = 'test') =>
  `Basic ${Buffer.from(`${who}:${secret}`).toString('base64')}`;
// RFC 8414 metadata as the client read it.
// biome-ignore lint/suspicious/noExplicitAny: members are read as the server sent them
export type Metadata = Record<string, any>;

// One HTTP exchange: the JSON body, if any, with the status.
export async function wire(
  url: string,
  authorization: string,
  fields?: Record<string, string>,
  method = fields ? 'POST' : 'GET',
) {
  const res = await fetch(url, {
    headers: { authorization },
    method,
    body: fields ? new URLSearchParams(fields) : undefined,
  });
  const text = await res.text();
  return { status: res.status, ...(text ? JSON.parse(text) : {}) };
}

export const discover = (issuer: string): Promise<Metadata> =>
  fetch(`${issuer}/.well-known/oauth-authorization-server`).then((r) => r.json());

// The client's check before it sends a Mission request: `mission_supported`
// for a request using only the base's members, and a profile's own member for
// a request under that profile: the Binding Profile's, or the member of the
// external schema profile this fixture models.
export const declares = (meta: Record<string, unknown>, request: 'base' | 'profile' | 'schema') =>
  meta[
    request === 'profile'
      ? 'mission_binding_profile_supported'
      : request === 'schema'
        ? 'example_schema_profile_supported'
        : 'mission_supported'
  ] === true;

// The client's requests to the authorization server, under its own client
// authentication and for one resource.
export function client(meta: Metadata, resource: string, authorization: string) {
  const token = (fields: Record<string, string>) =>
    wire(meta.token_endpoint, authorization, { resource, ...fields });
  return {
    meta,
    resource,
    token,
    // A pushed authorization request (RFC 9126). A Mission request carries
    // authorization_details: this client implements no derivation
    // specification, so it does not send one without them.
    push: async (fields: Record<string, string>) =>
      fields.mission_expires_in !== undefined && fields.authorization_details === undefined
        ? { status: 0, unsent: 'authorization_details' }
        : wire(meta.pushed_authorization_request_endpoint, authorization, fields),
    redeem: (code: string, code_verifier: string) =>
      token({ grant_type: 'authorization_code', code, code_verifier }),
    refresh: (refresh_token: string) => token({ grant_type: 'refresh_token', refresh_token }),
    // Token Exchange (RFC 8693) of an access token for narrower entries.
    exchange: (subject_token: string, authorization_details: string) =>
      token({
        grant_type: exchange,
        subject_token_type: access,
        subject_token,
        authorization_details,
      }),
    // RFC 7009.
    revoke: (value: string) => wire(meta.revocation_endpoint, authorization, { token: value }),
  };
}

// The Mission Record endpoint, with an endpoint access token.
export const record = (meta: Metadata, authorization: string, id: string) =>
  wire(`${meta.mission_record_endpoint}/${id}`, authorization);
export const end = (meta: Metadata, authorization: string, id: string) =>
  wire(`${meta.mission_record_endpoint}/${id}`, authorization, undefined, 'DELETE');
// An endpoint access token by client credentials: the endpoint URL as audience
// and a scope naming the operation.
export const credential = (meta: Metadata, authorization: string, scope: string) =>
  wire(meta.token_endpoint, authorization, {
    grant_type: 'client_credentials',
    resource: meta.mission_record_endpoint,
    scope,
  });

// A payment at the resource.
export const pay = (
  resource: string,
  token: string,
  amount: number,
  work_id?: string,
  extra = {},
) =>
  fetch(`${resource}/pay`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ amount, currency: 'USD', merchant: 'shop', work_id, ...extra }),
  });

// The client's check before it uses a first token response for the work:
// the Mission it requested, and under the profile the Intent and Subject.
// The expectation comes from the authenticated task, independently of the
// response. Only explicit account selection permits an unknown sub.
export type Expectation =
  | { kind: 'known'; account: { iss: string; sub: string } | undefined }
  | { kind: 'approver-selects' };
export function accept(
  t: Record<string, unknown>,
  confirmation: { profile: boolean; issuer: string; intentHash: string },
  expected: Expectation,
) {
  const { profile, issuer, intentHash } = confirmation;
  if (typeof t.mission_id !== 'string' || !t.mission_id) throw Error('no Mission');
  const subject = t.mission_subject as { iss?: unknown; sub?: unknown } | undefined;
  if (
    profile &&
    (t.mission_intent_hash !== intentHash || subject?.iss !== issuer ||
      typeof subject.sub !== 'string' || !subject.sub ||
      (expected.kind === 'known' && (!expected.account ||
        subject.iss !== expected.account.iss || subject.sub !== expected.account.sub)))
  )
    throw Error('unconfirmed');
  return t;
}

// The external client's check before it uses a first token response: the
// approval interaction confirms this issuer, the digest of the signed input the
// client sent and the Mission that the token response names.
export const confirmed = (
  confirmation: Record<string, unknown>,
  t: Record<string, unknown>,
  issuer: string,
  input: string,
) =>
  confirmation.issuer === issuer &&
  confirmation.input === input &&
  typeof confirmation.id === 'string' &&
  confirmation.id === t.mission_id;

// What a resource's challenge leaves the client to do. `mission_required` asks
// for a Mission-bound token rather than another of the same kind. Any other
// `mission_denial` value, recognized or not, gives no remedy beyond the error
// code's: `invalid_token` sends the client to the authorization server to learn
// why, by a refresh, and this client takes no automatic step for
// `insufficient_scope`.
export function remedy(header: string | null): 'mission' | 'refresh' | 'none' {
  const param = (name: string) => new RegExp(`(?:^|[\\s,])${name}="([^"]*)"`).exec(header ?? '')?.[1];
  const error = param('error');
  if (error === 'invalid_token' && param('mission_denial') === 'mission_required') return 'mission';
  if (error === 'invalid_token') return 'refresh';
  return 'none';
}

// Where the work stands: `active` while the client relies on the Mission;
// `discarded` when the first response was refused; `held` when a refusal
// stopped automatic retries and the grant is kept; `paused` while the Mission
// is in a state other than active; `ended` once the Mission ended; `awaiting`
// while a new Mission request awaits approval.
export type Phase = 'new' | 'active' | 'discarded' | 'held' | 'paused' | 'ended' | 'awaiting' | 'failed';
export type WorkOptions = {
  client_id: string;
  // Where the client sends payments.
  rs: string;
  // The Mission request's authorization_details, lifetime and further members.
  details: string;
  lifetime?: number;
  request?: Record<string, string>;
  // The user's decision at the authorization server: the code, or nothing.
  approve: (request_uri: string) => Promise<string | undefined>;
  // The check before first use, which throws to refuse. By default the
  // response must name a Mission.
  confirm?: (t: Record<string, unknown>) => void;
  // An endpoint access token for reading the Mission Record.
  reader?: string;
  // The refusal reasons this client knows to permit an automatic retry, and
  // how many it makes.
  retryable?: string[];
  retries?: number;
};
// One piece of work under one Mission, and the client's decisions about it.
// A call the client declines to make answers `{ status: 0 }` and sends nothing.
export function work(c: ReturnType<typeof client>, o: WorkOptions) {
  const s = { phase: 'new' as Phase, mission: '', access: '', refresh: '' };
  const retryable = new Set(o.retryable ?? ['suspended']);
  const retries = o.retries ?? 2;
  const confirm =
    o.confirm ??
    ((t: Record<string, unknown>) => {
      if (typeof t.mission_id !== 'string' || !t.mission_id) throw Error('no Mission');
    });
  const none = { status: 0 };
  const request = (challenge: string) =>
    c.push({
      response_type: 'code',
      client_id: o.client_id,
      resource: c.resource,
      code_challenge_method: 'S256',
      code_challenge: challenge,
      mission_expires_in: String(o.lifetime ?? 600),
      authorization_details: o.details,
      ...o.request,
    });
  // A token endpoint refusal. `mission_error`, with any value, ends the work.
  // A `mission_refusal` keeps the grant: the client retries automatically only
  // for a reason it knows permits it, and otherwise holds the work.
  function refused(r: Record<string, unknown>): 'retry' | 'stop' {
    if (r.mission_error !== undefined) {
      s.phase = 'ended';
      return 'stop';
    }
    if (typeof r.mission_refusal === 'string' && retryable.has(r.mission_refusal)) return 'retry';
    if (r.mission_refusal !== undefined) s.phase = 'held';
    return 'stop';
  }
  async function begin() {
    const verifier = randomBytes(32).toString('base64url');
    const par = await request(digest(verifier));
    const code = par.status === 201 ? await o.approve(par.request_uri) : undefined;
    if (!code) {
      s.phase = 'failed';
      return par;
    }
    const t = await c.redeem(code, verifier);
    if (t.status !== 200) {
      refused(t);
      if (s.phase === 'new') s.phase = 'failed';
      return t;
    }
    try {
      confirm(t);
    } catch {
      // Not used for the work. The client revokes what it received (RFC 7009).
      s.phase = 'discarded';
      for (const v of [t.access_token, t.refresh_token]) if (typeof v === 'string') await c.revoke(v);
      return t;
    }
    Object.assign(s, { phase: 'active', mission: t.mission_id, access: t.access_token, refresh: t.refresh_token ?? '' });
    return t;
  }
  // A refresh for the work. `explicit` is a retry the client's user asks for,
  // the only way out of `held`.
  async function renew(explicit = false) {
    if (!(s.phase === 'active' || (explicit && s.phase === 'held'))) return none;
    for (let attempt = 0; ; attempt++) {
      const r = await c.refresh(s.refresh);
      if (r.status === 200) {
        Object.assign(s, { phase: 'active', access: r.access_token, refresh: r.refresh_token ?? s.refresh });
        return r;
      }
      if (refused(r) === 'retry' && !explicit && attempt < retries) continue;
      if (r.mission_refusal !== undefined && s.phase === 'active') s.phase = 'held';
      return r;
    }
  }
  // A narrower token by exchange.
  async function narrow(details: string) {
    if (s.phase !== 'active') return none;
    const r = await c.exchange(s.access, details);
    if (r.status !== 200) refused(r);
    return r;
  }
  // A payment, with the client's remedy for a refusal. A held work still uses
  // the access token it holds, but takes no automatic step at the
  // authorization server.
  async function payment(amount: number, extra = {}) {
    if (!(s.phase === 'active' || s.phase === 'held')) return none;
    let res = await pay(o.rs, s.access, amount, undefined, extra);
    if (res.status === 200) return { status: 200 };
    const next = remedy(res.headers.get('www-authenticate'));
    if (next === 'mission') {
      // A Mission-bound credential: a new Mission request, which awaits approval.
      s.phase = 'awaiting';
      await request(digest(randomBytes(32).toString('base64url')));
    } else if (next === 'refresh' && (await renew()).status === 200)
      res = await pay(o.rs, s.access, amount, undefined, extra);
    return { status: res.status, remedy: next };
  }
  // The Mission's state from its record. A state other than `active`,
  // recognized or not, permits no reliance; `terminated`, with any reason,
  // ends the work for good.
  async function check() {
    if (!(s.phase === 'active' || s.phase === 'paused') || !o.reader) return none;
    const r = await record(c.meta, o.reader, s.mission);
    if (r.status !== 200) return r;
    s.phase = r.state === 'terminated' ? 'ended' : r.state === 'active' ? 'active' : 'paused';
    return r;
  }
  return {
    begin,
    renew: () => renew(),
    resume: () => renew(true),
    narrow,
    pay: payment,
    check,
    get phase() {
      return s.phase;
    },
    get mission() {
      return s.mission;
    },
    get access() {
      return s.access;
    },
  };
}
