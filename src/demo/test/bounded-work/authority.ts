// Local protocol witness. The trusted approver and operator use different
// credentials. Test-only clock and credentials never enter the shipped AS.
import { createHash, randomBytes } from 'node:crypto';
import { type Context, Hono } from 'hono';
import {
  calculateJwkThumbprint,
  compactVerify,
  decodeJwt,
  EmbeddedJWK,
  exportJWK,
  generateKeyPair,
  type JWTPayload,
  jwtVerify,
  SignJWT,
} from 'jose';
import { listen } from './transport.js';

const random = () => randomBytes(20).toString('base64url');
const iso = (n: number) => new Date(n * 1000).toISOString();
const digest = (s: string) => createHash('sha256').update(s).digest('base64url');
type Entry = {
  type: string;
  merchant: string;
  currency: string;
  max_minor: number;
  actions: string[];
  locations: string[];
};
type Intent = {
  goal: string;
  target_resources: string[];
  task_bounds: string[];
  expires_at: string;
};
function canonical(x: unknown): string {
  if (Array.isArray(x)) return `[${x.map(canonical).join(',')}]`;
  if (x && typeof x === 'object')
    return (
      '{' +
      Object.keys(x)
        .sort()
        .map((k) => `${JSON.stringify(k)}:${canonical(Reflect.get(x, k))}`)
        .join(',') +
      '}'
    );
  return JSON.stringify(x);
}
// A signed external input the AS admitted. `cumulative` is the external
// extension's limit over every access token issued under its `intent_id`.
type Source = { digest: string; mandate: string; instance: string; until: number; cumulative?: number };
type InputTrust = {
  issuer: string;
  key: CryptoKey;
  holder: CryptoKey;
  thumbprint: string;
  withdrawn: Set<string>;
};
type Proposal = {
  client: string;
  source?: Source;
  intent?: Intent;
  until: number;
  entry: Entry;
  lifetime: number;
  challenge: string;
  description: string;
  completion: string;
  // The entry as submitted, kept where enrichment changed it.
  submitted?: unknown;
};
type RecordData = {
  intent_hash?: string;
  id: string;
  issuer: string;
  created_at: string;
  expires_at: string;
  sub: string;
  client_id: string;
  authority_set: Entry[];
  work_id?: string;
};
// How a Mission renews, fixed at creation. AS-internal: never in the record.
type Form = 'refresh' | 'grant' | 'none';
type Mission = {
  source?: Source;
  record: RecordData;
  deadline: number;
  decision: { approver: string; work: string; completion: string; input?: string; submitted?: unknown };
  end?: { reason: string; terminated_at: string; cause: string; reporter: string };
  form: Form;
  // Local principals the AS authorized at creation to renew this Mission.
  renewers: Set<string>;
  // The ending authorization recorded at creation for a Mission without a refresh
  // token: its client and resource owner, and whether the explicit client-wide
  // policy held for the client then.
  ending?: { client: string; owner: string; wide: boolean };
};
// A test Workload Identity Provider and the stable mapping of its
// issuer-qualified agent identifiers to Mission clients.
type WorkloadTrust = {
  issuer: string;
  key: CryptoKey;
  principals: { iss: string; sub: string; client: string }[];
};
// A pushed request for a Mission Record endpoint token on behalf of a user.
type EndpointRequest = { client: string; scope: string; until: number; challenge: string };
type Credential = {
  mission: Mission;
  grant: string;
  entry: Entry;
  deadline: number;
  challenge?: string;
  // The DPoP key a renewed access token is bound to (RFC 9449).
  jkt?: string;
};
function entry(v: unknown, resource: string, merchants: string[]): v is Entry {
  if (!v || typeof v !== 'object') return false;
  const e = v as Entry;
  return (
    Object.keys(e).sort().join(',') === 'actions,currency,locations,max_minor,merchant,type' &&
    e.type === 'https://pay.example/types/fixed' &&
    typeof e.merchant === 'string' &&
    merchants.includes(e.merchant) &&
    e.currency === 'USD' &&
    Number.isSafeInteger(e.max_minor) &&
    e.max_minor > 0 &&
    Array.isArray(e.actions) &&
    e.actions.length === 1 &&
    e.actions[0] === 'pay' &&
    Array.isArray(e.locations) &&
    e.locations.length === 1 &&
    e.locations[0] === resource
  );
}
// A requested entry grants no more than an approved one: every member the
// same, and an amount no larger. Both are valid entries of the type.
function within(e: Entry, approved: Entry) {
  return (
    e.type === approved.type &&
    e.merchant === approved.merchant &&
    e.currency === approved.currency &&
    e.actions.join(' ') === approved.actions.join(' ') &&
    e.locations.join(' ') === approved.locations.join(' ') &&
    e.max_minor <= approved.max_minor
  );
}
function parse(raw: string) {
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}
async function parameters(c: Context) {
  const form = new URLSearchParams(await c.req.text());
  if ([...form.keys()].some((k) => form.getAll(k).length !== 1)) return null;
  return Object.fromEntries(form);
}
const auth = (c: Context, name: string) =>
  c.req.header('authorization') === `Basic ${Buffer.from(`${name}:test`).toString('base64')}`;
// Registered confidential clients. Each authenticates with its current secret.
const clients = new Set(['agent', 'worker', 'peer', 'kiosk', 'rs', 'auditor', 'operator', 'record-reader', 'outsider']);
// Clients that may request Missions.
const missionClients = new Set(['agent', 'worker', 'peer', 'kiosk']);
const jwtBearer = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
// `who` is the token subject or authenticated client; `user` is set only for
// a token issued to the client on behalf of a user.
type Caller =
  | { token: true; who: string; client: string; user?: string; scope: string[] }
  | { token: false; who: string; client: string };
export async function authority(
  clock: () => number,
  schema: boolean,
  profile = false,
  trust?: InputTrust,
  workload?: WorkloadTrust,
) {
  const app = new Hono();
  const { privateKey, publicKey } = await generateKeyPair('EdDSA');
  // Access token signing keys, published at `jwks_uri`. Ed25519 signs unless a
  // test selects another: RS256, which RFC 9068 Section 2.1 requires a resource
  // to accept, or ES256, which the payment resource is not configured to accept.
  const signing = {
    EdDSA: { kid: 'ed', privateKey, publicKey },
    RS256: { kid: 'rs', ...(await generateKeyPair('RS256')) },
    ES256: { kid: 'es', ...(await generateKeyPair('ES256')) },
  };
  const jwks = {
    keys: await Promise.all(
      Object.entries(signing).map(async ([alg, k]) => ({ ...(await exportJWK(k.publicKey)), kid: k.kid, alg, use: 'sig' })),
    ),
  };
  // Signs an access token with the selected key.
  const signed = (jwt: SignJWT) => {
    const k = signing[control.alg];
    return jwt.setProtectedHeader({ alg: control.alg, typ: 'at+jwt', kid: k.kid }).sign(k.privateKey);
  };
  const missions = new Map<string, Mission>(),
    pending = new Map<string, Proposal | EndpointRequest>(),
    tokens = new Map<string, Credential>();
  const audit = new Map<string, string>();
  // Ordinary access tokens issued for the payment resource, for introspection.
  const ordinary = new Map<string, { client: string; aud: string; exp: number; jkt?: string }>();
  // Authorization codes redeemed and refresh tokens replaced, each with the
  // Mission whose lineage it belonged to. A later presentation is replay.
  const spent = new Map<string, Mission>();
  const control = {
    resource: '',
    // The access token signing algorithm and lifetime in seconds.
    alg: 'EdDSA' as keyof typeof signing,
    ttl: 60,
    // Seconds after issuance before which access tokens are not valid
    // (`nbf`); no `nbf` by default.
    notBefore: undefined as undefined | number,
    // The schema server's enrichment table: merchant aliases and their
    // canonical identifiers. Empty unless a test sets it.
    aliases: {} as Record<string, string>,
    // The merchants the payment type admits.
    merchants: ['shop'],
    mint: true,
    // The external extension's mandatory cumulative-limit check. While it is
    // unavailable the AS issues nothing under a limited input and changes no
    // reservation.
    ledger: true,
    online: true,
    opaque: false,
    // Refresh-token rotation: each refresh replaces the presented token.
    rotate: false,
    // The deployment's classification of the payment resource. While it is
    // Mission-governed the server issues no token for it outside a Mission.
    // A test clears it only to mint a credential issued before the
    // classification, which the resource must still refuse.
    governed: true,
    // Failure injection: rewrites the first token response, as a server that
    // ignores the Mission request or an extension would answer.
    tamper: undefined as undefined | ((r: Record<string, unknown>) => Record<string, unknown>),
    // Failure injection: the server accepts a Request Object as plain JAR,
    // ignores the signed external input in it and answers a base success,
    // with no confirmation of the input in the approval interaction.
    ignoreInput: false,
    // Introspection discloses the Mission's state, and its termination, in the
    // inactive response for a Mission-bound token whose Mission is not active,
    // as the reference does. Off by default: the response is then
    // `{"active":false}` alone.
    disclose: false,
    // Per-Mission policy for the Mission Record endpoint: the subjects or
    // operator clients that may read or end each Mission ('*' for all).
    policy: {
      'record-reader': { read: '*' },
      operator: { end: '*' },
    } as Record<string, { read?: '*' | string[]; end?: '*' | string[] }>,
    // Each Mission client's configured renewal form ('refresh' when absent).
    // A Mission takes the form at creation and keeps it.
    forms: {} as Record<string, Form>,
    // The registration: scope values each client may obtain for the Mission Record
    // endpoint. Only an explicit change here grants or withdraws one; creating a
    // Mission never does.
    scopes: {
      'record-reader': ['mission:read'],
      operator: ['mission:end'],
      outsider: ['mission:read', 'mission:end'],
      agent: ['mission:read'],
      worker: ['mission:end'],
      peer: ['mission:end'],
      kiosk: ['mission:end'],
    } as Record<string, string[]>,
    // Clients whose registration allows no refresh tokens.
    refreshless: new Set<string>(),
    // The explicit policy that a client alone holds its credentials and may end
    // the Missions of every resource owner it serves. Confidential client
    // authentication does not imply it. Read when a Mission is created, to fix
    // its form and ending authorization, and again at each client-wide DELETE.
    clientWide: new Set<string>(),
    // Missions in `suspended`, a state another specification registers, which a
    // Mission can return from. The test sets and clears it.
    suspended: new Set<string>(),
    // Clients whose registration requires the signed external input in every
    // Mission request. Another Mission client can send a base-only request.
    inputRequired: new Set<string>(trust ? ['agent'] : []),
  };
  // Each client's current secret ('test' until rotated).
  const secrets: Record<string, string> = {};
  const secret = (id: string | null | undefined, password: string | null | undefined) =>
    id && clients.has(id) && password === (secrets[id] ?? 'test') ? id : null;
  // The authenticated client, null when authentication fails, undefined when absent.
  function basicClient(header: string | undefined) {
    if (!header?.startsWith('Basic ')) return undefined;
    const [id, password] = Buffer.from(header.slice(6), 'base64').toString().split(':');
    return secret(id, password);
  }
  // Credential rotation: a new secret replaces the old one. The client keeps
  // every authorization recorded for it, including its ending authorizations.
  const rotate = (client: string) => {
    secrets[client] = random();
    return secrets[client];
  };
  const form = (m: Mission) => m.form;
  // Endpoint authorization codes, renewal assertion jti values consumed, and
  // DPoP proof jti values seen.
  const endpointCodes = new Map<string, EndpointRequest & { user: string }>();
  const usedJti = new Set<string>();
  const proofJti = new Set<string>();
  const endpoint = await listen(app);
  const iss = endpoint.url;
  const admitted = new Set<string>();
  // The external extension's cumulative ledger: the total reserved under each
  // `intent_id`. Each access token issued under a limited input reserves its
  // `max_minor` when it is issued. Nothing settles or releases a reservation.
  const ledger = new Map<string, number>();
  // The Mission each `intent_id` approved. One approval per intent_id: a
  // reissued input carries the same intent_id under a new jti.
  const mandates = new Map<string, Mission>();
  const exhausted = 'example_cumulative_limit';
  // Synchronous: the caller issues the token in the same turn, or nothing.
  function reserve(c: Context, m: Mission, e: Entry, exchange: boolean) {
    const limit = m.source?.cumulative;
    if (limit === undefined) return undefined;
    if (!control.ledger) return c.json({ error: 'temporarily_unavailable' }, 503);
    const used = ledger.get(m.source!.mandate) ?? 0;
    // A condition of the Mission as a whole: the Mission continues and the
    // presented grant stays usable.
    if (used + e.max_minor > limit)
      return c.json(
        { error: exchange ? 'invalid_request' : 'mission_refused', mission_refusal: exhausted },
        400,
      );
    ledger.set(m.source!.mandate, used + e.max_minor);
    return undefined;
  }
  const withdrawn = (source: Source) =>
    trust?.withdrawn.has(source.instance) || trust?.withdrawn.has(source.mandate);
  // The external issuer signs a ceiling. The registered holder signs the
  // entire PAR input, including its PKCE challenge, using a Request Object.
  async function unpack(request: string) {
    if (!trust) throw Error('unsupported input');
    const currentDate = new Date(clock() * 1000);
    const { payload: jar } = await jwtVerify(request, trust.holder, {
      issuer: 'agent', audience: iss, algorithms: ['ES256'], typ: 'oauth-authz-req+jwt',
      requiredClaims: ['exp', 'iat', 'jti'], currentDate,
    });
    if (jar.iat! > clock() || jar.aud !== iss) throw Error('invalid request');
    const fields: Record<string, string> = {};
    for (const name of ['client_id', 'response_type', 'code_challenge_method', 'code_challenge', 'resource']) {
      if (typeof jar[name] !== 'string') throw Error('missing signed input');
      fields[name] = jar[name];
    }
    if (typeof jar.mission_expires_in !== 'number' || !Number.isSafeInteger(jar.mission_expires_in) ||
        !Array.isArray(jar.authorization_details))
      throw Error('invalid input');
    fields.mission_expires_in = String(jar.mission_expires_in);
    fields.authorization_details = JSON.stringify(jar.authorization_details);
    // Failure injection: a server that reads the Request Object's parameters
    // and ignores the signed input in it.
    if (control.ignoreInput) return { fields };
    if (typeof jar.intent_token !== 'string') throw Error('invalid request');
    const { payload: token } = await jwtVerify(jar.intent_token, trust.key, {
      issuer: trust.issuer, audience: iss, subject: 'alice', algorithms: ['ES256'], typ: 'intent+jwt',
      requiredClaims: ['exp', 'iat', 'jti'], currentDate,
    });
    const intent = token.intent as { intent_id?: unknown; approval_context?: unknown };
    const ceiling = token.authorization_details;
    if (token.aud !== iss || token.client_id !== 'agent' || token.iat! > clock() ||
        !token.jti || typeof token.jti !== 'string' || typeof intent?.intent_id !== 'string' || !intent.intent_id ||
        intent.approval_context !== 'attested_instruction' ||
        (token.cnf as { jkt?: unknown })?.jkt !== trust.thumbprint ||
        !Array.isArray(ceiling) || ceiling.length !== 1 || !entry(ceiling[0], control.resource, control.merchants))
      throw Error('invalid input');
    // A private claim of the external extension: the closed payment type has
    // no member for a cumulative limit.
    const cumulative = token.example_cumulative_max_minor;
    if (cumulative !== undefined && (!Number.isSafeInteger(cumulative) || (cumulative as number) <= 0))
      throw Error('invalid input');
    const source: Source = {
      digest: digest(jar.intent_token), instance: token.jti, mandate: intent.intent_id, until: token.exp!,
      ...(cumulative !== undefined ? { cumulative: cumulative as number } : {}),
    };
    if (withdrawn(source) || admitted.has(source.instance)) throw Error('unavailable input');
    return { fields, source, ceiling: ceiling[0].max_minor };
  }
  const records = `${iss}/missions`;
  const allowed = (who: string, op: 'read' | 'end', id: string) => {
    const grant = control.policy[who]?.[op];
    return grant === '*' || (grant?.includes(id) ?? false);
  };
  // The Mission's client acting for itself: its own client authentication or a
  // token issued to it for no resource owner. Its DELETE is client-wide.
  const itself = (e: Caller, m: Mission) =>
    e.client === m.record.client_id && (e.token ? e.user : undefined) === undefined;
  // The ending authorization of this Mission: a token issued to its client for
  // its resource owner, or its client acting for itself where the explicit
  // client-wide policy held at creation and still holds. Adding the policy later
  // never widens a resource-owner-bound authorization; withdrawing it stops the
  // client's own credentials. A token for another user never.
  const endingAuthorized = (e: Caller, m: Mission) => {
    const a = m.ending;
    if (!a || e.client !== a.client) return false;
    const user = e.token ? e.user : undefined;
    return user === undefined ? a.wide && control.clientWide.has(a.client) : user === a.owner;
  };
  // One credential per request: an endpoint access token, or for DELETE
  // client authentication in the Authorization header or the form body.
  async function caller(c: Context, method: 'GET' | 'DELETE'): Promise<Caller | Response> {
    const header = c.req.header('authorization');
    const form = new URLSearchParams(method === 'DELETE' ? await c.req.text() : '');
    const bearer = /^Bearer (\S+)$/.exec(header ?? '')?.[1];
    const basic = header?.startsWith('Basic ') ?? false;
    const posted = form.has('client_secret');
    if ([bearer !== undefined, basic, posted].filter(Boolean).length > 1)
      return c.json({ error: 'invalid_request' }, 400);
    if (bearer !== undefined) {
      try {
        const { payload } = await jwtVerify(bearer, publicKey, {
          algorithms: ['EdDSA'],
          typ: 'at+jwt',
          issuer: iss,
          audience: records,
          requiredClaims: ['exp', 'sub'],
          currentDate: new Date(clock() * 1000),
        });
        const scope = typeof payload.scope === 'string' ? payload.scope.split(' ') : [];
        const [who, client] = [String(payload.sub), String(payload.client_id)];
        return { token: true, who, client, ...(who !== client ? { user: who } : {}), scope };
      } catch {
        c.header('WWW-Authenticate', 'Bearer error="invalid_token"');
        return c.json({ error: 'invalid_token' }, 401);
      }
    }
    if (method === 'DELETE' && (basic || posted)) {
      const who = basic
        ? basicClient(header)
        : secret(form.get('client_id'), form.get('client_secret'));
      if (who) return { token: false, who, client: who };
      // RFC 6749 Section 5.2: 401 with a challenge for the header method.
      if (basic) c.header('WWW-Authenticate', 'Basic realm="missions"');
      return c.json({ error: 'invalid_client' }, basic ? 401 : 400);
    }
    c.header('WWW-Authenticate', method === 'GET' ? 'Bearer' : 'Bearer, Basic realm="missions"');
    return c.body(null, 401);
  }
  const scopeDenied = (c: Context, scope: string) => {
    c.header('WWW-Authenticate', `Bearer error="insufficient_scope", scope="${scope}"`);
    return c.json({ error: 'insufficient_scope' }, 403);
  };
  const anchor = (typ: string, value: unknown) =>
    `sha-256:${digest(canonical({ typ, iss, value }))}`;
  function end(m: Mission, cause: string, reporter: string) {
    if (m.end) return;
    const expired = clock() >= m.deadline;
    m.end = {
      reason: expired ? 'expired' : 'revoked',
      terminated_at: iso(expired ? m.deadline : clock()),
      cause: expired ? 'expired' : cause,
      reporter: expired ? 'clock' : reporter,
    };
  }
  function state(m: Mission) {
    if (m.source && withdrawn(m.source)) end(m, 'withdrawn', 'origin');
    if (clock() >= m.deadline) end(m, 'expired', 'clock');
    return m.end ? 'terminated' : control.suspended.has(m.record.id) ? 'suspended' : 'active';
  }
  // Issuance gating for a Mission that is not active. An ended Mission gets its
  // reason. A refused first issuance through a validated code spends the code and
  // ends the Mission. Any other refusal under a suspended Mission consumes,
  // rotates and revokes nothing, so the grant stays usable.
  function gate(c: Context, m: Mission, grant: 'code' | 'renewal' | 'exchange', code?: string) {
    if (grant === 'code') {
      tokens.delete(code ?? '');
      end(m, 'first_issuance_refused', 'gate');
    }
    const error = grant === 'exchange' ? 'invalid_request' : 'invalid_grant';
    if (m.end) return c.json({ error, mission_error: m.end.reason }, 400);
    return c.json(
      { error: grant === 'exchange' ? error : 'mission_refused', mission_refusal: 'suspended' },
      400,
    );
  }
  // `mission_supported` declares that a Mission request using only the base's
  // members is accepted. The profile and the schema case apply to every
  // Mission, so their servers do not advertise it; each advertises its own
  // members instead. `example_schema_profile_supported` belongs to the
  // external schema profile this fixture models, not to the Mission family.
  // The external input is required of a client by registration.
  app.get('/.well-known/oauth-authorization-server', (c) =>
    c.json({
      issuer: iss,
      ...(profile || schema ? {} : { mission_supported: true }),
      ...(schema ? { example_schema_profile_supported: true } : {}),
      ...(profile
        ? {
            mission_binding_profile_supported: true,
            mission_intent_supported: true,
            mission_approval_ceremony_supported: true,
            mission_commitments_supported: true,
            mission_status_supported: true,
            mission_status_signing_alg_values_supported: ['EdDSA'],
          }
        : {}),
      mission_record_endpoint: `${iss}/missions`,
      pushed_authorization_request_endpoint: `${iss}/par`,
      authorization_endpoint: `${iss}/authorize`,
      token_endpoint: `${iss}/token`,
      introspection_endpoint: `${iss}/introspect`,
      revocation_endpoint: `${iss}/revoke`,
      jwks_uri: `${iss}/jwks`,
      authorization_details_types_supported: ['https://pay.example/types/fixed'],
    }),
  );
  app.get('/jwks', (c) => c.json(jwks));
  app.post('/par', async (c) => {
    const who = basicClient(c.req.header('authorization'));
    if (!who || !missionClients.has(who)) return c.json({ error: 'invalid_client' }, 401);
    let p = await parameters(c);
    // A request for a Mission Record endpoint token on behalf of a user.
    if (p?.resource === records) {
      const scope = (p.scope ?? '').split(' ').filter(Boolean);
      if (
        Object.keys(p).length !== 6 ||
        p.client_id !== who ||
        p.response_type !== 'code' ||
        p.code_challenge_method !== 'S256' ||
        !p.code_challenge ||
        !scope.length ||
        scope.some((v) => !control.scopes[who]?.includes(v))
      )
        return c.json({ error: 'invalid_request' }, 400);
      const uri = `urn:ietf:params:oauth:request_uri:${random()}`;
      pending.set(uri, { client: who, scope: scope.join(' '), until: clock() + 60, challenge: p.code_challenge });
      return c.json({ request_uri: uri, expires_in: 60 }, 201);
    }
    let input: Awaited<ReturnType<typeof unpack>> | undefined;
    if (control.inputRequired.has(who) || p?.request !== undefined) {
      if (!p?.request || p.client_id !== who || Object.keys(p).length !== 2)
        return c.json({ error: 'invalid_request' }, 400);
      try {
        input = await unpack(p.request);
        p = input.fields;
      } catch {
        return c.json({ error: 'invalid_request' }, 400);
      }
    }
    if (
      p?.client_id !== who ||
      p.response_type !== 'code' ||
      p.code_challenge_method !== 'S256' ||
      !p.code_challenge ||
      p.resource !== control.resource ||
      p.intent_token !== undefined ||
      profile !== (p.mission_intent !== undefined) ||
      !/^[1-9][0-9]*$/.test(p.mission_expires_in ?? '') ||
      Number(p.mission_expires_in) > 86400 ||
      // No derivation specification: a Mission request needs entries.
      p.authorization_details === undefined
    )
      return c.json({ error: 'invalid_request' }, 400);
    const a = parse(p.authorization_details ?? '');
    // Enrichment in the schema case: a configured merchant alias resolves to
    // its canonical identifier before review. The manager approves the
    // canonical entry, which the record and every token then carry.
    const submitted =
      schema && Array.isArray(a) && a.length === 1 && typeof a[0]?.merchant === 'string' &&
      Object.hasOwn(control.aliases, a[0].merchant)
        ? a[0]
        : undefined;
    if (submitted) a[0] = { ...submitted, merchant: control.aliases[submitted.merchant] };
    if (!Array.isArray(a) || a.length !== 1 || !entry(a[0], control.resource, control.merchants))
      return c.json({ error: 'invalid_authorization_details' }, 400);
    if (schema && (!p.description || !p.completion || p.work_id !== undefined))
      return c.json({ error: 'invalid_request' }, 400);
    const intent = profile ? parse(p.mission_intent)?.intent : undefined;
    if (
      profile &&
      (!intent?.goal ||
        !Array.isArray(intent.task_bounds) ||
        !Array.isArray(intent.target_resources) ||
        !intent.target_resources.includes(control.resource) ||
        !Number.isFinite(Date.parse(intent.expires_at)) ||
        Date.parse(intent.expires_at) / 1000 <= clock())
    )
      return c.json({ error: 'invalid_request' }, 400);
    if (input?.source) {
      if (a[0].max_minor >= input.ceiling) return c.json({ error: 'invalid_authorization_details' }, 400);
      if (a[0].max_minor > (input.source.cumulative ?? Infinity))
        return c.json({ error: 'invalid_authorization_details' }, 400);
      const work = mandates.get(input.source.mandate);
      // A reissued input never revives work that ended,
      if (work && state(work) === 'terminated') return c.json({ error: 'invalid_request' }, 400);
      // and never opens a second Mission, with a fresh cumulative limit,
      // beside work that continues.
      if (work && state(work) !== 'terminated') return c.json({ error: 'invalid_request' }, 400);
      if (admitted.has(input.source.instance)) return c.json({ error: 'invalid_request' }, 400);
      admitted.add(input.source.instance);
    }
    const uri = `urn:ietf:params:oauth:request_uri:${random()}`;
    pending.set(uri, {
      client: who,
      ...(input?.source ? { source: input.source } : {}),
      ...(profile ? { intent } : {}),
      until: clock() + 60,
      entry: a[0],
      lifetime: Number(p.mission_expires_in),
      challenge: p.code_challenge,
      description: schema ? p.description : '',
      completion: schema ? p.completion : '',
      ...(submitted ? { submitted } : {}),
    });
    return c.json({ request_uri: uri, expires_in: 60 }, 201);
  });
  // Approval interactions the AS allocates: opening a pushed request consumes
  // its request_uri, so each request has at most one interaction, and the
  // approval event identifier is allocated with it, before any decision.
  const interactions = new Map<
    string,
    { req: Proposal | EndpointRequest; approvalEventId: string; person: string }
  >();
  // The first outcome of each interaction: a retried delivery receives it again.
  const decisions = new Map<string, { code: string; id?: string } | { error: string }>();
  // Trusted decision surface. The test principal opens the pushed request and
  // reads the stored disclosure before approving. In the schema case only the
  // manager resolves a pending Mission request, for Alice, and a signed external
  // input names Alice. Otherwise the approving user is the Mission's resource
  // owner. Any test user can authorize an endpoint token for itself.
  const users = schema ? ['manager'] : ['alice', 'bob'];
  const approves = (person: string, p: Proposal | EndpointRequest) =>
    'scope' in p || (schema ? person === 'manager' : !p.source || person === 'alice');
  app.get('/authorize', (c) => {
    const uri = c.req.query('request_uri') ?? '',
      p = pending.get(uri),
      person = users.find((u) => auth(c, u));
    if (!person || !p || clock() >= p.until || !approves(person, p))
      return c.body(null, 403);
    pending.delete(uri);
    const interaction = random();
    interactions.set(interaction, { req: p, approvalEventId: random(), person });
    if ('scope' in p) return c.json({ interaction, scope: p.scope });
    return c.json({
      interaction,
      entry: p.entry,
      lifetime: p.lifetime,
      intent: p.intent,
      input: p.source?.digest,
      work: p.description,
      completion: p.completion,
      ...(p.submitted ? { submitted: p.submitted } : {}),
    });
  });
  app.post('/authorize', async (c) => {
    const who = users.find((u) => auth(c, u));
    if (!who) return c.body(null, 403);
    const p = await parameters(c),
      interaction = p?.interaction ?? '',
      opened = interactions.get(interaction),
      req = opened?.req;
    if (opened && opened.person !== who) return c.body(null, 403);
    const prior = decisions.get(interaction);
    if (prior) return 'error' in prior ? c.json(prior, 403) : c.json(prior);
    if (!opened || !req || clock() >= req.until) return c.json({ error: 'access_denied' }, 403);
    const refuse = (error = 'access_denied') => {
      decisions.set(interaction, { error });
      return c.json({ error }, 403);
    };
    if (p?.decision === 'deny') return refuse();
    if (p?.decision !== 'approve') return c.json({ error: 'access_denied' }, 403);
    if ('scope' in req) {
      const code = random();
      endpointCodes.set(code, { ...req, until: clock() + 60, user: who });
      decisions.set(interaction, { code });
      return c.json({ code });
    }
    if (req.source && withdrawn(req.source)) return refuse();
    // A retried request with a reissued input gets no second approval.
    if (req.source && mandates.has(req.source.mandate)) return refuse();
    const id = random(),
      code = random(),
      deadline = Math.min(
        clock() + req.lifetime,
        req.source?.until ?? Infinity,
        req.intent ? Math.floor(Date.parse(req.intent.expires_at) / 1000) : Infinity,
      );
    if (deadline <= clock()) return refuse();
    // The renewal form, the renewal authorization and the ending authorization are
    // fixed here, at creation, from the client's registration and the policy now.
    // A form other than `refresh` needs an ending authorization the client can
    // already exercise at the Mission Record endpoint: client authentication under
    // the client-wide policy, otherwise an endpoint token for the resource owner
    // carrying `mission:end`, which only the registration grants. In the schema
    // case only the manager authorizes tokens, so Alice cannot. Without one the
    // Mission is `refresh` if the registration allows refresh tokens, otherwise
    // none is created.
    const client = req.client,
      wide = control.clientWide.has(client),
      exercisable = wide || (!schema && (control.scopes[client] ?? []).includes('mission:end')),
      allowed = (f: Form) => (f === 'refresh' ? !control.refreshless.has(client) : exercisable),
      form = [control.forms[client] ?? 'refresh', 'refresh' as const].find(allowed);
    if (!form) return refuse('unauthorized_client');
    const owner = schema || req.source ? 'alice' : who;
    const subject = { iss, sub: owner };
    const facts = req.intent
      ? {
          intent: req.intent,
          intent_hash: anchor('mission-intent', req.intent),
          authority_hash: anchor('mission-authority-set', [req.entry]),
          approval_event_id: opened.approvalEventId,
          approver: subject,
          subject,
          authority_source: { type: 'user_delegated' },
          approver_authentication: { auth_time: clock(), acr: 'urn:example:interactive' },
        }
      : {};
    const record = {
      ...facts,
      id,
      issuer: iss,
      client_id: req.client,
      sub: owner,
      authority_set: [req.entry],
      created_at: iso(clock()),
      expires_at: iso(deadline),
      ...(schema ? { work_id: random() } : {}),
    };
    const mission: Mission = {
      ...(req.source ? { source: req.source } : {}),
      record,
      deadline,
      // What decided: the approver, what was disclosed, and the digest of the
      // signed external input the approver confirmed.
      decision: {
        approver: who,
        work: req.description,
        completion: req.completion,
        ...(req.source ? { input: req.source.digest } : {}),
        ...(req.submitted ? { submitted: req.submitted } : {}),
      },
      form,
      renewers: new Set(form === 'grant' ? [client] : []),
      ...(form === 'refresh' ? {} : { ending: { client, owner, wide } }),
    };
    missions.set(id, mission);
    if (req.source) mandates.set(req.source.mandate, mission);
    tokens.set(code, {
      mission,
      entry: req.entry,
      challenge: req.challenge,
      deadline: Math.min(clock() + 60, deadline),
      grant: 'authorization_code',
    });
    // Test approval channel, outside the OAuth token response.
    const result = { id, code, ...(req.source ? { input: req.source.digest, issuer: iss } : {}) };
    decisions.set(interaction, result);
    return c.json(result);
  });
  // Client credentials: an ordinary token for an unclassified resource, or a
  // token for the Mission Record endpoint, which is not a Mission request.
  async function clientToken(c: Context, who: string, p: Record<string, string>) {
    if (p.resource !== records) {
      if (p.resource !== control.resource || control.governed)
        return c.json({ error: 'invalid_target' }, 400);
      // Bound to the key of a DPoP proof when one is presented (RFC 9449).
      const jkt = await proofKey(c);
      if (jkt === null) return c.json({ error: 'invalid_dpop_proof' }, 400);
      const exp = clock() + control.ttl;
      const access_token = await signed(
        new SignJWT({ client_id: who, ...(jkt ? { cnf: { jkt } } : {}) })
          .setIssuer(iss)
          .setSubject(who)
          .setAudience(control.resource)
          .setIssuedAt(clock())
          .setJti(random())
          .setExpirationTime(exp),
      );
      ordinary.set(access_token, { client: who, aud: control.resource, exp, ...(jkt ? { jkt } : {}) });
      return c.json({ access_token, token_type: jkt ? 'DPoP' : 'Bearer', expires_in: control.ttl });
    }
    const scope = (p.scope ?? '').split(' ').filter(Boolean);
    if (!scope.length || scope.some((v) => !control.scopes[who]?.includes(v)))
      return c.json({ error: 'invalid_scope' }, 400);
    return endpointToken(c, who, who, scope.join(' '));
  }
  // A Mission Record endpoint token. Its subject is the client acting for
  // itself, or the user it was issued for.
  async function endpointToken(c: Context, who: string, sub: string, scope: string) {
    const access_token = await new SignJWT({ client_id: who, scope })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'at+jwt' })
      .setIssuer(iss)
      .setSubject(sub)
      .setAudience(records)
      .setIssuedAt(clock())
      .setJti(random())
      .setExpirationTime(clock() + 600)
      .sign(privateKey);
    return c.json({ access_token, token_type: 'Bearer', expires_in: 600, scope });
  }
  const access = 'urn:ietf:params:oauth:token-type:access_token';
  const accessToken = (m: Mission, e: Entry, exp: number, jkt?: string) =>
    control.opaque
      ? Promise.resolve(random())
      : signed(
          new SignJWT({
            mission: { issuer: iss, id: m.record.id },
            client_id: m.record.client_id,
            sub: m.record.sub,
            authorization_details: [e],
            ...(schema ? { work_id: m.record.work_id } : {}),
            ...(jkt ? { cnf: { jkt } } : {}),
            ...(control.notBefore !== undefined ? { nbf: clock() + control.notBefore } : {}),
          })
            .setIssuer(iss)
            .setAudience(control.resource)
            .setIssuedAt(clock())
            .setJti(random())
            .setExpirationTime(exp),
        );
  // A DPoP proof at the token endpoint (RFC 9449 Section 4.3): the thumbprint of
  // its key, undefined when none is presented, null when a check fails.
  async function proofKey(c: Context) {
    const header = c.req.header('dpop');
    if (header === undefined) return undefined;
    try {
      const { payload, protectedHeader } = await jwtVerify(header, EmbeddedJWK, {
        typ: 'dpop+jwt',
        algorithms: ['ES256'],
        currentDate: new Date(clock() * 1000),
      });
      const { htm, htu, iat, jti } = payload;
      if (
        htm !== 'POST' ||
        htu !== `${iss}/token` ||
        typeof jti !== 'string' ||
        typeof iat !== 'number' ||
        Math.abs(iat - clock()) > 60 ||
        payload.ath !== undefined ||
        proofJti.has(jti) ||
        !protectedHeader.jwk
      )
        return null;
      proofJti.add(jti);
      return await calculateJwkThumbprint(protectedHeader.jwk);
    } catch {
      return null;
    }
  }
  // The fixture's renewal grant: an RFC 7523 JWT bearer assertion from the
  // test Workload Identity Provider, presented without client authentication.
  // Its `mission` claim only selects. An assertion carrying `cnf.jkt` (RFC 7800)
  // is holder-bound and needs a DPoP proof for that key. Every failure before
  // the Mission gate, including a missing, invalid or other-key proof, an
  // unknown Mission and one the principal may not renew, is the same bare
  // invalid_grant.
  async function renew(c: Context, p: Record<string, string>) {
    if (!workload) return c.json({ error: 'unsupported_grant_type' }, 400);
    const bare = () => c.json({ error: 'invalid_grant' }, 400);
    let a: JWTPayload;
    try {
      const { protectedHeader } = await compactVerify(p.assertion ?? '', workload.key, {
        algorithms: ['ES256'],
      });
      if (protectedHeader.typ !== 'example-workload-grant+jwt') return bare();
      a = decodeJwt(p.assertion ?? '');
    } catch {
      return bare();
    }
    const selector = a.mission as { id?: unknown; issuer?: unknown } | undefined;
    if (
      a.iss !== workload.issuer ||
      a.aud !== iss ||
      !a.sub ||
      !a.jti ||
      a.iat === undefined ||
      a.exp === undefined ||
      a.iat > clock() ||
      a.exp - a.iat > 60 ||
      typeof selector?.id !== 'string' ||
      selector.issuer !== iss
    )
      return bare();
    const { jti, exp: until } = a;
    if (clock() >= until) return bare();
    if (usedJti.has(jti)) return bare();
    const jkt = await proofKey(c);
    if (jkt === null) return bare();
    const cnf = a.cnf as { jkt?: unknown } | undefined;
    if (cnf !== undefined && (typeof cnf?.jkt !== 'string' || cnf.jkt !== jkt)) return bare();
    const principal = workload.principals.find((x) => x.iss === a.iss && x.sub === a.sub)?.client;
    const m = missions.get(selector.id);
    if (!principal || !m || form(m) !== 'grant' || !m.renewers.has(principal)) return bare();
    if (p.resource !== control.resource) return c.json({ error: 'invalid_target' }, 400);
    // Only now the Mission: an ended Mission's reason, then a suspension.
    if (state(m) !== 'active') return gate(c, m, 'renewal');
    const approved = m.record.authority_set[0];
    const requested =
      p.authorization_details === undefined ? [approved] : parse(p.authorization_details);
    if (
      !approved ||
      !Array.isArray(requested) ||
      requested.length !== 1 ||
      !entry(requested[0], control.resource, control.merchants) ||
      !within(requested[0], approved)
    )
      return c.json({ error: 'invalid_authorization_details' }, 400);
    const e = requested[0];
    const exp = Math.min(m.deadline, clock() + control.ttl);
    const jwt = await accessToken(m, e, exp, jkt);
    // Nothing asynchronous between the final checks and consuming the jti.
    if (usedJti.has(jti)) return bare();
    if (state(m) !== 'active') return gate(c, m, 'renewal');
    if (!control.mint) return c.json({ error: 'temporarily_unavailable' }, 503);
    const limited = reserve(c, m, e, false);
    if (limited) return limited;
    usedJti.add(jti);
    tokens.set(jwt, { mission: m, entry: e, deadline: exp, grant: access, ...(jkt ? { jkt } : {}) });
    audit.set(digest(jwt), m.record.id);
    return c.json({
      access_token: jwt,
      token_type: jkt ? 'DPoP' : 'Bearer',
      expires_in: exp - clock(),
      mission_id: m.record.id,
      mission_expires_at: m.record.expires_at,
      authorization_details: [e],
      work_id: m.record.work_id,
    });
  }
  app.post('/token', async (c) => {
    const header = c.req.header('authorization');
    const p = await parameters(c);
    if (p?.grant_type === jwtBearer && header === undefined) return renew(c, p);
    const who = basicClient(header);
    if (!who) return c.json({ error: 'invalid_client' }, 401);
    if (!p) return c.json({ error: 'invalid_request' }, 400);
    if (p.grant_type === 'client_credentials') return clientToken(c, who, p);
    if (!missionClients.has(who)) return c.json({ error: 'unauthorized_client' }, 400);
    const exchange = p.grant_type === 'urn:ietf:params:oauth:grant-type:token-exchange';
    const first = p.grant_type === 'authorization_code';
    // An endpoint authorization code: a token for the user who authorized it.
    const delegated = first ? endpointCodes.get(p.code ?? '') : undefined;
    if (delegated) {
      if (
        delegated.client !== who ||
        delegated.challenge !== digest(p.code_verifier ?? '') ||
        clock() >= delegated.until ||
        p.resource !== records
      )
        return c.json({ error: 'invalid_grant' }, 400);
      endpointCodes.delete(p.code ?? '');
      return endpointToken(c, who, delegated.user, delegated.scope);
    }
    // RFC 6749 Section 4.1.2: replay of a redeemed code, or presentation of a
    // replaced refresh token, revokes the lineage. A Mission that already ended
    // keeps its reason. The refusal carries neither Mission member. Another
    // client's presentation is refused and revokes nothing.
    const replayed = first
      ? spent.get(p.code ?? '')
      : p.grant_type === 'refresh_token'
        ? spent.get(p.refresh_token ?? '')
        : undefined;
    if (replayed) {
      if (replayed.record.client_id === who) end(replayed, 'lineage_replay', who);
      return c.json({ error: 'invalid_grant' }, 400);
    }
    if (
      exchange &&
      (p.subject_token_type !== access ||
        (p.requested_token_type && p.requested_token_type !== access) ||
        p.child_actor ||
        p.mission_intent)
    )
      return c.json({ error: 'invalid_request' }, 400);
    const k = exchange ? p.subject_token : first ? p.code : p.refresh_token;
    const src = tokens.get(k ?? '');
    const invalid = exchange ? 'invalid_request' : 'invalid_grant';
    if (
      !src ||
      src.mission.record.client_id !== who ||
      src.grant !== (exchange ? access : p.grant_type) ||
      (first && src.challenge !== digest(p.code_verifier ?? ''))
    )
      return c.json({ error: invalid }, 400);
    if (p.resource !== control.resource) return c.json({ error: 'invalid_target' }, 400);
    const m = src.mission;
    const grant = first ? 'code' : exchange ? 'exchange' : 'renewal';
    // An ended Mission first, then the grant's own expiry, then a suspension.
    if (state(m) === 'terminated') return gate(c, m, grant, k);
    if (clock() >= src.deadline) return c.json({ error: invalid }, 400);
    if (state(m) !== 'active') return gate(c, m, grant, k);
    const requested =
      p.authorization_details === undefined ? [src.entry] : parse(p.authorization_details);
    if (
      !Array.isArray(requested) ||
      requested.length !== 1 ||
      !entry(requested[0], control.resource, control.merchants) ||
      !within(requested[0], src.entry)
    )
      return c.json({ error: 'invalid_authorization_details' }, 400);
    const e = requested[0];
    const exp = Math.min(m.deadline, clock() + control.ttl, exchange ? src.deadline : Infinity);
    // A refresh with a DPoP proof binds the new access token to its key (RFC 9449).
    const jkt = p.grant_type === 'refresh_token' ? await proofKey(c) : undefined;
    if (jkt === null) return c.json({ error: 'invalid_dpop_proof' }, 400);
    const jwt = await accessToken(m, e, exp, jkt);
    // Nothing asynchronous between the final state check and consumption.
    if (tokens.get(k) !== src) return c.json({ error: invalid }, 400);
    if (state(m) !== 'active') return gate(c, m, grant, k);
    if (!control.mint || clock() >= Math.min(src.deadline, exp))
      return c.json({ error: 'temporarily_unavailable' }, 503);
    // At refresh `mission_refused`, at exchange `invalid_request`, each with
    // `mission_refusal`. PAR bounds a Mission's entry by the limit.
    const limited = reserve(c, m, e, exchange);
    if (limited) return limited;
    const rotating = p.grant_type === 'refresh_token' && control.rotate;
    // Only a `refresh` Mission's lineage carries refresh tokens.
    const refresh = (first && form(m) === 'refresh') || rotating ? random() : undefined;
    if (first || rotating) {
      tokens.delete(k);
      spent.set(k, m);
    }
    if (refresh) {
      tokens.set(refresh, {
        mission: m,
        entry: src.entry,
        deadline: m.deadline,
        grant: 'refresh_token',
      });
    }
    tokens.set(jwt, { mission: m, entry: e, deadline: exp, grant: access, ...(jkt ? { jkt } : {}) });
    audit.set(digest(jwt), m.record.id);
    const response = {
      access_token: jwt,
      token_type: jkt ? 'DPoP' : 'Bearer',
      ...(first && profile
        ? { mission_intent_hash: m.record.intent_hash, mission_subject: { iss, sub: m.record.sub } }
        : {}),
      expires_in: exp - clock(),
      refresh_token: refresh,
      issued_token_type: exchange ? access : undefined,
      mission_id: m.record.id,
      mission_expires_at: m.record.expires_at,
      authorization_details: [e],
      work_id: m.record.work_id,
    };
    return c.json(first && control.tamper ? control.tamper(response) : response);
  });
  app.post('/introspect', async (c) => {
    if (!auth(c, 'rs')) return c.body(null, 401);
    if (!control.online) return c.body(null, 503);
    // The instant of this observation, on the test clock (RFC 9110 Section 6.6.1).
    c.header('Date', new Date(clock() * 1000).toUTCString());
    const token = (await parameters(c))?.token ?? '';
    const plain = ordinary.get(token);
    if (plain)
      return c.json(
        clock() >= plain.exp
          ? { active: false }
          : {
              active: true,
              iss,
              aud: plain.aud,
              exp: plain.exp,
              client_id: plain.client,
              sub: plain.client,
              ...(plain.jkt ? { cnf: { jkt: plain.jkt } } : {}),
            },
      );
    const src = tokens.get(token);
    if (control.disclose && src?.grant === access && state(src.mission) !== 'active') {
      const m = src.mission;
      return c.json({
        active: false,
        mission: {
          issuer: iss,
          id: m.record.id,
          state: state(m),
          ...(m.end ? { termination: { reason: m.end.reason, terminated_at: m.end.terminated_at } } : {}),
        },
      });
    }
    if (
      src?.grant !== 'urn:ietf:params:oauth:token-type:access_token' ||
      clock() >= src.deadline ||
      state(src.mission) !== 'active'
    )
      return c.json({ active: false });
    return c.json({
      active: true,
      iss,
      aud: control.resource,
      exp: src.deadline,
      ...(src.jkt ? { cnf: { jkt: src.jkt } } : {}),
      client_id: src.mission.record.client_id,
      mission: { issuer: iss, id: src.mission.record.id },
      authorization_details: [src.entry],
      work_id: src.mission.record.work_id,
    });
  });
  // RFC 7009. Revoking a refresh token revokes its lineage and ends the
  // Mission; the token stays recognized so a later refresh reports the end.
  // Revoking an access token alone leaves the Mission active.
  app.post('/revoke', async (c) => {
    const who = basicClient(c.req.header('authorization'));
    if (!who) return c.json({ error: 'invalid_client' }, 401);
    const p = await parameters(c);
    if (!p?.token) return c.json({ error: 'invalid_request' }, 400);
    const src = tokens.get(p.token);
    if (!src) return c.body(null, 200);
    // Only the Mission's client revokes its credentials.
    if (who !== src.mission.record.client_id) return c.json({ error: 'invalid_request' }, 400);
    if (src.grant === 'refresh_token') end(src.mission, 'lineage_revoked', who);
    if (src.grant === 'urn:ietf:params:oauth:token-type:access_token') tokens.delete(p.token);
    return c.body(null, 200);
  });
  app.get('/audit/:digest', (c) => {
    if (!auth(c, 'auditor')) return c.body(null, 403);
    const id = audit.get(c.req.param('digest'));
    return id ? c.json({ issuer: iss, id }) : c.body(null, 404);
  });
  app.get('/missions/:id', async (c) => {
    c.header('Cache-Control', 'no-store');
    c.header('Vary', 'Accept');
    const reader = await caller(c, 'GET');
    if (reader instanceof Response) return reader;
    if (!reader.token || !reader.scope.includes('mission:read'))
      return scopeDenied(c, 'mission:read');
    const signed = c.req.header('accept') === 'application/mission-status-response+jwt';
    if (signed && !profile) return c.json({ error: 'not_acceptable' }, 406);
    const nonce = c.req.header('mission-nonce');
    const audience = c.req.header('mission-audience');
    if (
      signed &&
      (!nonce ||
        !/^[A-Za-z0-9_-]{16,128}$/.test(nonce) ||
        (audience !== undefined && !/^[!-+\x2d-~]{1,2048}$/.test(audience)))
    )
      return c.json({ error: 'invalid_request' }, 400);
    if (signed && audience && audience !== control.resource) return c.body(null, 404);
    const m = missions.get(c.req.param('id'));
    // An unknown Mission and one this caller may not read look alike.
    if (!m || !allowed(reader.who, 'read', m.record.id)) return c.body(null, 404);
    if (signed) {
      const observed = state(m);
      const version = m.end ? 2 : 1;
      const mission = {
        issuer: iss,
        id: m.record.id,
        expires_at: m.record.expires_at,
        state: observed,
        version,
        fresh_until: iso(clock() + 15),
        ...(m.end
          ? { termination: { reason: m.end.reason, terminated_at: m.end.terminated_at, version } }
          : {}),
      };
      const jwt = await new SignJWT({
        nonce,
        mission,
        ...(audience
          ? {
              authorization_details:
                observed === 'active'
                  ? m.record.authority_set.filter((e) => e.locations.includes(audience))
                  : [],
            }
          : {}),
      })
        .setProtectedHeader({ alg: 'EdDSA', typ: 'mission-status-response+jwt', kid: 'fixture' })
        .setIssuer(iss)
        .setSubject(reader.who)
        .setAudience(audience ?? reader.who)
        .setIssuedAt(clock())
        .setExpirationTime(clock() + 30)
        .sign(privateKey);
      c.header('Content-Type', 'application/mission-status-response+jwt');
      return c.body(jwt);
    }
    return c.json({ ...m.record, state: state(m), termination: m.end, decision: m.decision });
  });
  app.delete('/missions/:id', async (c) => {
    c.header('Cache-Control', 'no-store');
    const ender = await caller(c, 'DELETE');
    if (ender instanceof Response) return ender;
    if (ender.token && !ender.scope.includes('mission:end')) return scopeDenied(c, 'mission:end');
    const m = missions.get(c.req.param('id'));
    // A policy grant of ending lets the Mission's own client end it, whatever
    // the renewal form, only while the client-wide policy holds for it too.
    const granted =
      m !== undefined &&
      allowed(ender.who, 'end', m.record.id) &&
      (!itself(ender, m) || control.clientWide.has(ender.client));
    if (!m || !(granted || endingAuthorized(ender, m))) return c.body(null, 404);
    end(m, 'terminated', ender.who);
    return c.body(null, 204);
  });
  app.post('/missions/:id/report', async (c) => {
    const cause = (await parameters(c))?.cause;
    const reporter = cause === 'withdrawn' ? 'manager' : 'agent';
    if (
      !schema ||
      !cause ||
      !['withdrawn', 'completed', 'abandoned'].includes(cause) ||
      !auth(c, reporter)
    )
      return c.body(null, 403);
    const m = missions.get(c.req.param('id'));
    if (!m) return c.body(null, 404);
    end(m, cause, reporter);
    return c.body(null, 204);
  });
  return { ...endpoint, publicKey, jwks: `${iss}/jwks`, control, rotate };
}
