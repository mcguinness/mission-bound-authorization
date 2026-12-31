import { randomBytes } from 'node:crypto';
import {
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  jwtVerify,
  SignJWT,
} from 'jose';
import { Hono } from 'hono';
import { expect, it } from 'vitest';
import { authority } from './authority.js';
import { auditor } from './auditor.js';
import {
  access,
  accept as check,
  basic,
  client,
  confirmed,
  credential as endpointCredential,
  declares,
  digest,
  discover,
  end,
  type Expectation,
  exchange,
  pay,
  record,
  type WorkOptions,
  wire,
  work,
} from './client.js';
import { json, proxy, type Reply, type Seen } from './proxy.js';
import { payments } from './resource.js';
import { listen } from './transport.js';

// A fixed instant well before the run date. Every party reads the test clock.
const T0 = Date.parse('2026-01-15T09:00:00Z') / 1000;
async function setup(
  mode: 'local' | 'introspect',
  schema: boolean,
  profile = false,
  external = false,
  // The resource's introspection cache bound, and an intermediate cache
  // between the resource and the introspection endpoint. Both off by default.
  // The resource's acceptance window and clock uncertainty, and a rewriting
  // proxy in front of the introspection endpoint.
  options: { cache?: number; relay?: boolean; window?: number; uncertainty?: number | null; via?: boolean; merchants?: string[] } = {},
) {
  let now = T0;
  const origin = await generateKeyPair('ES256');
  const agent = await generateKeyPair('ES256');
  const thumbprint = await calculateJwkThumbprint(await exportJWK(agent.publicKey));
  const trust = { issuer: 'https://origin.example', key: origin.publicKey, holder: agent.publicKey, thumbprint, withdrawn: new Set<string>() };
  const as = await authority(() => now, schema, profile, external ? trust : undefined);
  // The intermediate cache forwards each lookup and keeps the first response
  // for each token. While `hold` is set it answers from what it kept, with the
  // AS's Date and an Age (RFC 9111 Section 5.1), or with only one of them as
  // `headers` selects. `delay` advances the clock after the AS has answered,
  // as transit would.
  const relay = {
    hold: false,
    delay: 0,
    headers: 'both' as 'both' | 'date' | 'age',
    kept: new Map<string, { body: string; date: string }>(),
    url: '',
    close: async () => {},
  };
  if (options.relay) {
    const app = new Hono();
    app.post('/introspect', async (c) => {
      const body = await c.req.text();
      const token = new URLSearchParams(body).get('token') ?? '';
      const json = { 'content-type': 'application/json' };
      const kept = relay.kept.get(token);
      if (relay.hold && kept)
        return c.body(kept.body, 200, {
          ...json,
          ...(relay.headers === 'age' ? {} : { date: kept.date }),
          ...(relay.headers === 'date' ? {} : { age: String(now - Date.parse(kept.date) / 1000) }),
        });
      const r = await fetch(`${as.url}/introspect`, {
        method: 'POST',
        headers: { authorization: c.req.header('authorization') ?? '', 'content-type': 'application/x-www-form-urlencoded' },
        body,
      });
      const text = await r.text();
      const date = r.headers.get('date') ?? '';
      if (!r.ok) return c.body(null, 503);
      if (!relay.kept.has(token)) relay.kept.set(token, { body: text, date });
      now += relay.delay;
      return c.body(text, 200, { ...json, date });
    });
    const served = await listen(app);
    relay.url = served.url;
    relay.close = served.close;
  }
  const via = options.via ? await proxy(as.url) : undefined;
  // The resource verifies JWTs with the keys the AS publishes at its jwks_uri.
  const rs = await payments(as.url, as.jwks, () => now, mode, schema, {
    ...(options.cache !== undefined ? { cache: options.cache } : {}),
    ...(options.relay ? { introspection: `${relay.url}/introspect` } : {}),
    ...(via ? { introspection: `${via.url}/introspect` } : {}),
    ...(options.window !== undefined ? { window: options.window } : {}),
    ...(options.uncertainty !== undefined ? { uncertainty: options.uncertainty } : {}),
    ...(options.merchants ? { merchants: options.merchants } : {}),
  });
  if (options.merchants) as.control.merchants = options.merchants;
  as.control.resource = rs.url;
  as.control.opaque = mode === 'introspect';
  const meta = await fetch(`${as.url}/.well-known/oauth-authorization-server`).then((r) =>
    r.json(),
  );
  const rm = await fetch(`${rs.url}/.well-known/oauth-protected-resource`).then((r) => r.json());
  expect(meta.issuer).toBe(as.url);
  // The profile and the schema case refuse a request with only the base's
  // members, so their servers do not advertise `mission_supported`. The
  // profile server advertises each composed layer's member and its own, the
  // schema server its external profile's member.
  expect(meta.mission_supported).toBe(profile || schema ? undefined : true);
  expect(meta.example_schema_profile_supported).toBe(schema || undefined);
  if (profile)
    expect(meta).toMatchObject({
      mission_intent_supported: true,
      mission_approval_ceremony_supported: true,
      mission_commitments_supported: true,
      mission_binding_profile_supported: true,
    });
  expect(rm).toMatchObject({
    resource: rs.url,
    mission_required: true,
    authorization_servers: [as.url],
  });
  const detail = (max_minor: number, extra = {}) =>
    JSON.stringify([
      {
        type: 'https://pay.example/types/fixed',
        actions: ['pay'],
        locations: [rs.url],
        currency: 'USD',
        merchant: 'shop',
        max_minor,
        ...extra,
      },
    ]);
  // The independent client, authenticated as `agent`, for the payment resource.
  const own = client(meta, rs.url, basic('agent'));
  const send = own.token;
  const intent = {
    expires_at: new Date((now + 3600) * 1000).toISOString(),
    goal: 'Pay approved invoices',
    target_resources: [rs.url],
    task_bounds: ['One merchant'],
  };
  // A Mission request's fields. `extra` and `omit` let a test forge a request
  // the client itself would not send.
  const fields = (extra: Record<string, string> = {}, omit: string[] = []) => {
    const out: Record<string, string> = {
      response_type: 'code',
      client_id: 'agent',
      resource: rs.url,
      code_challenge_method: 'S256',
      mission_expires_in: '600',
      ...(profile ? { mission_intent: JSON.stringify({ intent }) } : {}),
      authorization_details: detail(50000),
      ...(schema
        ? {
            description: 'Pay approved invoices',
            completion: 'Agent reports that filing succeeded',
          }
        : {}),
      ...extra,
    };
    for (const name of omit) delete out[name];
    return out;
  };
  // A test's probe of the PAR endpoint, outside the client.
  const par = (extra: Record<string, string> = {}, omit: string[] = []) =>
    wire(meta.pushed_authorization_request_endpoint, basic('agent'), fields(extra, omit));
  async function signedInput(challenge: string, lifetime: number, limit: number, overrides = {}) {
    const instance = randomBytes(16).toString('hex');
    const mandate = randomBytes(16).toString('hex');
    const input = await new SignJWT({
      client_id: 'agent', cnf: { jkt: thumbprint },
      intent: { intent_id: mandate, approval_context: 'attested_instruction' },
      authorization_details: JSON.parse(detail(75000)), ...overrides,
    }).setIssuer(trust.issuer).setSubject('alice').setAudience(as.url).setJti(instance)
      .setIssuedAt(now).setExpirationTime(now + 900).setProtectedHeader({ alg: 'ES256', typ: 'intent+jwt' }).sign(origin.privateKey);
    const request = await new SignJWT({
      client_id: 'agent', response_type: 'code', code_challenge_method: 'S256', code_challenge: challenge,
      resource: rs.url, mission_expires_in: lifetime, authorization_details: JSON.parse(detail(limit)), intent_token: input,
    }).setIssuer('agent').setAudience(as.url).setJti(randomBytes(16).toString('hex'))
      .setIssuedAt(now).setExpirationTime(now + 60).setProtectedHeader({ alg: 'ES256', typ: 'oauth-authz-req+jwt' }).sign(agent.privateKey);
    return { instance, mandate, input: digest(input), request };
  }
  const push = (request: string, extra = {}) =>
    wire(meta.pushed_authorization_request_endpoint, basic('agent'), { client_id: 'agent', request, ...extra });
  const sources = new Map<string, { instance: string; mandate: string }>();
  async function approve(lifetime = 600, limit = 50000) {
    const verifier = randomBytes(32).toString('base64url');
    const signed = external ? await signedInput(digest(verifier), lifetime, limit) : undefined;
    const { request_uri } = signed ? await push(signed.request) : await own.push(fields({
      authorization_details: detail(limit),
      code_challenge: digest(verifier),
      mission_expires_in: String(lifetime),
    }));
    expect(request_uri).toBeTruthy();
    const person = basic(schema ? 'manager' : 'alice');
    const open = () =>
      wire(`${meta.authorization_endpoint}?${new URLSearchParams({ request_uri })}`, person);
    const shown = await open();
    expect(shown.entry).toEqual(JSON.parse(detail(limit))[0]);
    expect(shown.lifetime).toBe(lifetime);
    if (signed) expect(shown.input).toBe(signed.input);
    // The AS's interaction, not the request_uri, keys the decision: a second
    // open of the request gets no second interaction, and the request_uri
    // decides nothing.
    expect(await open()).toEqual({ status: 403 });
    expect(await wire(meta.authorization_endpoint, person, { request_uri, decision: 'approve' })).toEqual({
      status: 403,
      error: 'access_denied',
    });
    const decide = () =>
      wire(meta.authorization_endpoint, person, { interaction: shown.interaction, decision: 'approve' });
    // Two competing deliveries of the decision yield one outcome, one code.
    const [approved, competing] = await Promise.all([decide(), decide()]);
    expect(competing).toEqual(approved);
    if (signed) {
      expect(approved).toMatchObject({ issuer: as.url, input: signed.input, id: expect.any(String) });
      sources.set(approved.id, { instance: signed.instance, mandate: signed.mandate });
    }
    expect(await decide()).toEqual(approved);
    const redeem = (code_verifier = verifier) => own.redeem(approved.code, code_verifier);
    return { id: approved.id, redeem };
  }
  const intentHash = `sha-256:${digest(JSON.stringify({ iss: as.url, typ: 'mission-intent', value: intent }))}`;
  // The client's check before it uses a first token response for the work.
  // The task authenticated Alice: the expected account unless a test says otherwise.
  const accept = (t: Record<string, unknown>, expected: Expectation = { kind: 'known', account: { iss: as.url, sub: 'alice' } }) =>
    check(t, { profile, issuer: as.url, intentHash }, expected);
  async function start(lifetime = 600, limit = 50000) {
    const { id, redeem } = await approve(lifetime, limit);
    expect(await redeem('wrong')).toMatchObject({ error: 'invalid_grant' });
    const t = await redeem();
    expect(t).toMatchObject({ status: 200, mission_id: id });
    expect(t.refresh_token).toBeTruthy();
    if (profile) {
      const expected = `sha-256:${digest(JSON.stringify({ iss: as.url, typ: 'mission-intent', value: intent }))}`;
      expect(t.mission_intent_hash).toBe(expected);
      expect(t.mission_subject).toEqual({ iss: as.url, sub: 'alice' });
    } else expect(t.mission_intent_hash).toBeUndefined();
    expect(t.authority_hash).toBeUndefined();
    accept(t);
    return t;
  }
  const call = (token: string, amount: number, work_id?: string, extra = {}) =>
    pay(rs.url, token, amount, work_id, extra);
  const path = (id: string) => `${meta.mission_record_endpoint}/${id}`;
  // Endpoint access tokens: audience is the endpoint URL, scope names the operation.
  const credential = async (who: string, scope: string) => {
    const t = await endpointCredential(meta, basic(who), scope);
    expect(t).toMatchObject({ status: 200, scope });
    return `Bearer ${t.access_token}`;
  };
  const reader = await credential('record-reader', 'mission:read');
  return {
    as,
    rs,
    meta,
    par, fields, signedInput, push, sources, withdrawn: trust.withdrawn,
    accept,
    approve,
    start,
    send,
    detail,
    call,
    path,
    reader,
    credential,
    now: () => now,
    get: (id: string) => record(meta, reader, id),
    end: (id: string, cred = basic('operator')) => end(meta, cred, id),
    report: (id: string, cause: string, actor: string) =>
      wire(`${path(id)}/report`, basic(actor), { cause }),
    refresh: (t: string) => own.refresh(t),
    narrow: (t: string, n: number, extra = {}) => own.exchange(t, detail(n, extra)),
    audit: (t: string) => wire(`${as.url}/audit/${digest(t)}`, basic('auditor')),
    // The approval channel step by step: open a pushed request, then decide it.
    open: (request_uri: string, who: string) =>
      wire(`${meta.authorization_endpoint}?${new URLSearchParams({ request_uri })}`, basic(who)),
    decide: (interaction: string, who: string, decision = 'approve') =>
      wire(meta.authorization_endpoint, basic(who), { interaction, decision }),
    advance: (n: number) => {
      now += n;
    },
    relay,
    via,
    // Another consumer's lookup through the intermediate cache.
    prime: (token: string) => wire(`${relay.url}/introspect`, basic('rs'), { token }),
    close: async () => {
      await rs.close();
      await relay.close();
      await via?.close();
      await as.close();
    },
  };
}
async function isolation(mode: 'local' | 'introspect', schema: boolean, profile: boolean, external = false) {
  const f = await setup(mode, schema, profile, external);
  try {
    const one = await f.start(),
      two = await f.start();
    const id = one.mission_id;
    expect(id).not.toEqual(two.mission_id);
    const before = await f.get(id);
    expect(before.state).toBe('active');
    if (schema) {
      expect(before.decision).toEqual({
        approver: 'manager',
        work: 'Pay approved invoices',
        completion: 'Agent reports that filing succeeded',
      });
      expect((await f.call(one.access_token, 100, two.work_id)).status).toBe(403);
      expect((await f.call(one.access_token, 100)).status).toBe(403);
    }
    const link = { id, issuer: f.as.url };
    expect(await (await f.call(one.access_token, 100, one.work_id)).json()).toMatchObject({
      mission: link,
    });
    expect(await f.audit(one.access_token)).toMatchObject(link);
    expect(await f.narrow(two.access_token, 60000)).toMatchObject({
      error: 'invalid_authorization_details',
    });
    for (const extra of [{ currency: 'EUR' }, { merchant: 'other' }, { unknown: true }]) {
      expect(await f.narrow(two.access_token, 20000, extra)).toMatchObject({
        error: 'invalid_authorization_details',
      });
    }
    const t = await f.narrow(two.access_token, 25000);
    expect(t.mission_id).toBe(two.mission_id);
    expect(t.refresh_token).toBeUndefined();
    expect(await f.narrow(t.access_token, 40000)).toMatchObject({
      error: 'invalid_authorization_details',
    });
    expect((await f.call(t.access_token, 25001, two.work_id)).status).toBe(403);
    expect((await f.call(t.access_token, 25000, two.work_id)).status).toBe(200);
    const second = await f.get(two.mission_id);
    const third = await f.start(300, 60000);
    expect(third.mission_id).not.toBe(two.mission_id);
    expect((await f.get(third.mission_id)).authority_set[0].max_minor).toBe(60000);
    expect(await f.get(two.mission_id)).toEqual(second);
    expect(await f.end(id, f.reader)).toMatchObject({
      status: 403,
      error: 'insufficient_scope',
    });
    f.as.control.mint = false;
    expect((await f.end(id)).status).toBe(204);
    f.as.control.mint = true;
    expect(await f.refresh(one.refresh_token)).toMatchObject({
      error: 'invalid_grant',
      mission_error: 'revoked',
    });
    expect(await f.narrow(one.access_token, 1)).toMatchObject({
      error: 'invalid_request',
      mission_error: 'revoked',
    });
    const after = await f.get(id);
    expect(after).toMatchObject({
      state: 'terminated',
      decision: before.decision,
      authority_set: before.authority_set,
      termination: { cause: 'terminated' },
    });
    f.advance(1);
    await f.end(id);
    expect(await f.get(id)).toEqual(after);
    expect((await f.call(one.access_token, 1, one.work_id)).status).toBe(
      mode === 'introspect' ? 401 : 200,
    );
    f.advance(59);
    expect((await f.call(one.access_token, 1, one.work_id)).status).toBe(401);
    expect(await f.audit(one.access_token)).toMatchObject(link);
    const live = await f.refresh(two.refresh_token);
    expect(live.mission_id).toBe(two.mission_id);
    expect((await f.call(live.access_token, 1, two.work_id)).status).toBe(200);
  } finally {
    await f.close();
  }
}
it('base isolates W1 and W2 with local validation', async () => {
  await isolation('local', false, false);
});
it('base isolates W1 and W2 with introspect validation', async () => {
  await isolation('introspect', false, false);
});
it('external Intent Token isolates W1 and W2 from signed PAR through withdrawal', async () => {
  await isolation('introspect', false, false, true);
  await isolation('local', false, false, true);
});
it('binds the external ceiling and holder, rejects reuse and tracks withdrawal by either source identifier', async () => {
  const f = await setup('introspect', false, false, true);
  try {
    const sign = (amount: number, overrides = {}) => f.signedInput(digest('proof'), 600, amount, overrides);
    const equal = await sign(75000);
    expect(await f.push(equal.request)).toMatchObject({ error: 'invalid_authorization_details' });
    expect(await f.push((await sign(50000, { cnf: { jkt: 'wrong' } })).request)).toMatchObject({ error: 'invalid_request' });
    const good = await sign(50000);
    expect(await f.push(good.request, { mission_expires_in: '900' })).toMatchObject({ error: 'invalid_request' });
    expect((await f.push(good.request)).status).toBe(201);
    expect(await f.push(good.request)).toMatchObject({ error: 'invalid_request' });
    const [one, two] = await Promise.all([f.start(), f.start()]);
    f.withdrawn.add(f.sources.get(one.mission_id)!.instance);
    expect(await f.refresh(one.refresh_token)).toMatchObject({ error: 'invalid_grant', mission_error: 'revoked' });
    expect((await f.narrow(two.access_token, 100)).status).toBe(200);
    f.withdrawn.add(f.sources.get(two.mission_id)!.mandate);
    expect(await f.narrow(two.access_token, 100)).toMatchObject({ error: 'invalid_request', mission_error: 'revoked' });
  } finally {
    await f.close();
  }
});
it('schema isolates W1 and W2 with local validation', async () => {
  await isolation('local', true, false);
});
it('schema isolates W1 and W2 with introspect validation', async () => {
  await isolation('introspect', true, false);
});
it('profile isolates W1 and W2 with local validation', async () => {
  await isolation('local', false, true);
});
it('profile isolates W1 and W2 with introspect validation', async () => {
  await isolation('introspect', false, true);
});
it('stops immediately on knowledge, denies stale introspection and never extends the approved deadline', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, true);
    try {
      const a = await f.start(8);
      expect(a.expires_in).toBe(8);
      f.rs.notify('https://wrong.example', a.mission_id);
      expect((await f.call(a.access_token, 1, a.work_id)).status).toBe(200);
      f.advance(8);
      expect((await f.call(a.access_token, 1, a.work_id)).status).toBe(401);
      expect((await f.get(a.mission_id)).termination.cause).toBe('expired');
      const b = await f.start();
      if (mode === 'local') {
        await f.end(b.mission_id);
        f.rs.notify(f.as.url, b.mission_id);
        const ordinaryRequest = { grant_type: 'client_credentials' };
        expect(await f.send(ordinaryRequest)).toMatchObject({
          status: 400,
          error: 'invalid_target',
        });
        // A credential issued before the deployment classified the resource.
        f.as.control.governed = false;
        const ordinary = await f.send(ordinaryRequest);
        f.as.control.governed = true;
        const denied = await f.call(ordinary.access_token, 1);
        expect(denied.status).toBe(401);
        expect(denied.headers.get('WWW-Authenticate')).toContain(
          'mission_denial="mission_required"',
        );
        expect(denied.headers.get('WWW-Authenticate')).toContain('error="invalid_token"');
        expect(denied.headers.get('WWW-Authenticate')).toContain(
          `resource_metadata="${f.rs.url}/.well-known/oauth-protected-resource"`,
        );
      } else f.as.control.online = false;
      expect((await f.call(b.access_token, 1, b.work_id)).status).toBe(401);
    } finally {
      await f.close();
    }
  }
});
it('preserves the first authenticated ending including before code exchange', async () => {
  const f = await setup('local', true);
  try {
    for (const cause of ['completed', 'abandoned', 'withdrawn']) {
      const p = await f.approve();
      expect((await f.report(p.id, cause, 'stranger')).status).toBe(403);
      const reporter = cause === 'withdrawn' ? 'manager' : 'agent';
      expect((await f.report(p.id, cause, reporter)).status).toBe(204);
      expect(await p.redeem()).toMatchObject({ error: 'invalid_grant', mission_error: 'revoked' });
      // The first cause, its authenticated source and its time are recorded,
      // and a later DELETE replaces none of them (mission-base#lifecycle, D1478 F14).
      const first = (await f.get(p.id)).termination;
      expect(first).toEqual({
        reason: 'revoked',
        cause,
        reporter,
        terminated_at: new Date(f.now() * 1000).toISOString(),
      });
      f.advance(1);
      expect((await f.end(p.id)).status).toBe(204);
      expect((await f.get(p.id)).termination).toEqual(first);
    }
  } finally {
    await f.close();
  }
});
it('rejects Intent Token Pattern A on ordinary exchange and refuses unsupported PAR inputs', async () => {
  const f = await setup('local', false);
  try {
    expect(
      await f.send({
        grant_type: exchange,
        subject_token_type: 'urn:ietf:params:oauth:token-type:intent_token',
        subject_token: 'untrusted',
      }),
    ).toMatchObject({ error: 'invalid_request' });
    expect(await f.par({ code_challenge: 'example', intent_token: 'untrusted' })).toMatchObject({
      error: 'invalid_request',
    });
  } finally {
    await f.close();
  }
});

it('reads signed state after DELETE with a separate credential and a fresh nonce', async () => {
  const f = await setup('local', false, true);
  const mime = 'application/mission-status-response+jwt';
  const fresh = () => randomBytes(20).toString('base64url');
  try {
    const id = (await f.start()).mission_id;
    const read = (nonce: string, audience?: string, authorization = f.reader, key = id) =>
      fetch(f.path(key), {
        headers: {
          authorization,
          accept: mime,
          'Mission-Nonce': nonce,
          ...(audience ? { 'Mission-Audience': audience } : {}),
        },
      });
    const verify = async (
      res: Response,
      nonce: string,
      audience = 'record-reader',
      expectedId = id,
    ) => {
      if (res.headers.get('content-type') !== mime) throw Error('media');
      expect(res.headers.get('cache-control')).toBe('no-store');
      const { payload } = await jwtVerify(await res.text(), f.as.publicKey, {
        algorithms: ['EdDSA'],
        typ: 'mission-status-response+jwt',
        issuer: f.as.url,
        audience,
        subject: 'record-reader',
        currentDate: new Date(f.now() * 1000),
      });
      const m = payload.mission as { issuer: string; id: string; fresh_until: string };
      if (
        m.issuer !== f.as.url ||
        m.id !== expectedId ||
        payload.nonce !== nonce ||
        !(Date.parse(m.fresh_until) > f.now() * 1000)
      )
        throw Error('binding');
      return payload;
    };
    expect((await read('', f.rs.url)).status).toBe(400);
    expect((await read(fresh(), undefined, basic('operator'))).status).toBe(401);
    const unauthorized = await read(fresh(), 'https://other.example');
    const unknown = await read(fresh(), undefined, f.reader, 'absent');
    expect([unauthorized.status, unknown.status]).toEqual([404, 404]);
    expect(await unauthorized.text()).toBe(await unknown.text());
    const n = fresh();
    const active = await read(n, f.rs.url);
    await expect(verify(active.clone(), fresh(), f.rs.url)).rejects.toThrow('binding');
    await expect(verify(active.clone(), n, f.rs.url, 'other')).rejects.toThrow('binding');
    await expect(verify(active.clone(), n, 'wrong')).rejects.toThrow();
    await expect(verify(new Response('{}'), n)).rejects.toThrow('media');
    expect((await verify(active.clone(), n, f.rs.url)).authorization_details).toHaveLength(1);
    expect((await f.end(id, f.reader)).status).toBe(403);
    f.as.control.mint = false;
    expect((await f.end(id)).status).toBe(204);
    const first = fresh(),
      last = fresh();
    const receipt = await verify(await read(first), first);
    expect(receipt.authorization_details).toBeUndefined();
    expect(receipt.mission).toMatchObject({
      state: 'terminated',
      termination: { reason: 'revoked', version: 2 },
    });
    expect((await f.end(id)).status).toBe(204);
    expect((await verify(await read(last), last)).mission).toEqual(receipt.mission);
    f.advance(16);
    await expect(verify(active, n, f.rs.url)).rejects.toThrow('binding');
  } finally {
    await f.close();
  }
});
it('refuses a signed read on a base-only server without falling back to JSON', async () => {
  const f = await setup('local', false);
  try {
    const id = (await f.start()).mission_id;
    const res = await fetch(f.path(id), {
      headers: {
        authorization: f.reader,
        accept: 'application/mission-status-response+jwt',
        'Mission-Nonce': randomBytes(20).toString('base64url'),
      },
    });
    expect(res.status).toBe(406);
    expect((await f.get(id)).state).toBe('active');
  } finally {
    await f.close();
  }
});
it('refuses a Mission request without authorization_details with invalid_request', async () => {
  const f = await setup('local', false);
  try {
    const challenge = { code_challenge: digest('verifier') };
    expect(await f.par(challenge)).toMatchObject({ status: 201 });
    expect(await f.par(challenge, ['authorization_details'])).toMatchObject({
      status: 400,
      error: 'invalid_request',
    });
    expect(await f.par({ ...challenge, authorization_details: '[]' })).toMatchObject({
      status: 400,
      error: 'invalid_authorization_details',
    });
    for (const mission_expires_in of ['0', '-60', '1.5', '60s'])
      expect(await f.par({ ...challenge, mission_expires_in })).toMatchObject({
        status: 400,
        error: 'invalid_request',
      });
  } finally {
    await f.close();
  }
});
it('returns the first outcome to a retried approval decision after the request expires', async () => {
  const f = await setup('local', false);
  try {
    const opened = async (request_uri: string) =>
      (await wire(`${f.meta.authorization_endpoint}?${new URLSearchParams({ request_uri })}`, basic('alice')))
        .interaction as string;
    const decide = (interaction: string, decision: string) =>
      wire(f.meta.authorization_endpoint, basic('alice'), { interaction, decision });
    const approved = await opened((await f.par({ code_challenge: digest('one') })).request_uri);
    const first = await decide(approved, 'approve');
    expect(first).toMatchObject({ status: 200 });
    expect(first.code).toBeTruthy();
    f.advance(61);
    expect(await decide(approved, 'approve')).toEqual(first);
    expect((await f.get(first.id)).state).toBe('active');
    const declined = await opened((await f.par({ code_challenge: digest('two') })).request_uri);
    const refusal = await decide(declined, 'deny');
    expect(refusal).toEqual({ status: 403, error: 'access_denied' });
    expect(await decide(declined, 'deny')).toEqual(refusal);
    expect(await decide(declined, 'approve')).toEqual(refusal);
  } finally {
    await f.close();
  }
});
it('authorizes the Mission Record endpoint by endpoint token scope, per Mission, and refuses mixed credentials', async () => {
  const f = await setup('local', false);
  try {
    const one = await f.start(),
      two = await f.start();
    const [w1, w2] = [one.mission_id, two.mission_id];
    const raw = (id: string, authorization?: string, method = 'GET') =>
      fetch(f.path(id), { method, headers: authorization ? { authorization } : {} });
    const anonymous = await raw(w1);
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers.get('www-authenticate')).toMatch(/^Bearer/);
    expect(anonymous.headers.get('www-authenticate')).not.toContain('error=');
    expect(anonymous.headers.get('cache-control')).toBe('no-store');
    for (const token of [`Bearer ${one.access_token}`, 'Bearer not-a-token']) {
      const refused = await raw(w1, token);
      expect(refused.status).toBe(401);
      expect(refused.headers.get('www-authenticate')).toContain('error="invalid_token"');
    }
    expect(
      await wire(f.meta.token_endpoint, basic('record-reader'), {
        grant_type: 'client_credentials',
        resource: f.meta.mission_record_endpoint,
        scope: 'mission:end',
      }),
    ).toMatchObject({ status: 400, error: 'invalid_scope' });
    const ender = await f.credential('operator', 'mission:end');
    for (const id of [w1, 'absent']) {
      const scoped = await raw(id, ender);
      expect(scoped.status).toBe(403);
      expect(scoped.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
      expect(await f.end(id, f.reader)).toMatchObject({
        status: 403,
        error: 'insufficient_scope',
      });
    }
    const unknown = await raw('absent', f.reader);
    expect(unknown.status).toBe(404);
    const notFound = await unknown.text();
    const outsider = await f.credential('outsider', 'mission:read mission:end');
    const own = await f.credential('agent', 'mission:read');
    for (const token of [outsider, own]) {
      const hidden = await raw(w1, token);
      expect(hidden.status).toBe(404);
      expect(await hidden.text()).toBe(notFound);
    }
    expect((await f.end(w1, outsider)).status).toBe(404);
    f.as.control.policy.outsider = { read: [w2] };
    expect((await raw(w2, outsider)).status).toBe(200);
    expect((await raw(w1, outsider)).status).toBe(404);
    expect(
      await wire(f.path(w1), ender, { client_id: 'operator', client_secret: 'test' }, 'DELETE'),
    ).toMatchObject({ status: 400, error: 'invalid_request' });
    expect(
      await wire(
        f.path(w1),
        basic('operator'),
        { client_id: 'operator', client_secret: 'test' },
        'DELETE',
      ),
    ).toMatchObject({ status: 400, error: 'invalid_request' });
    const wrong = await fetch(f.path(w1), {
      method: 'DELETE',
      headers: { authorization: `Basic ${Buffer.from('operator:wrong').toString('base64')}` },
    });
    expect(wrong.status).toBe(401);
    expect(await wrong.json()).toEqual({ error: 'invalid_client' });
    expect(wrong.headers.get('www-authenticate')).toMatch(/^Basic/);
    expect((await f.end(w1, basic('agent'))).status).toBe(404);
    expect((await f.get(w1)).state).toBe('active');
    expect((await f.end(w1, ender)).status).toBe(204);
    expect((await f.get(w1)).termination).toMatchObject({ reason: 'revoked' });
    expect((await f.get(w2)).state).toBe('active');
  } finally {
    await f.close();
  }
});
it('ends a Mission when its client revokes the refresh token and not when it revokes an access token', async () => {
  const f = await setup('introspect', false);
  try {
    expect(f.meta.revocation_endpoint).toBe(`${f.as.url}/revoke`);
    const revoke = (token: string, who = 'agent') =>
      wire(f.meta.revocation_endpoint, basic(who), { token });
    const one = await f.start(),
      two = await f.start();
    expect(await revoke(two.refresh_token, 'record-reader')).toMatchObject({
      status: 400,
      error: 'invalid_request',
    });
    expect(await revoke(two.access_token)).toEqual({ status: 200 });
    expect((await f.call(two.access_token, 1)).status).toBe(401);
    expect((await f.get(two.mission_id)).state).toBe('active');
    const renewed = await f.refresh(two.refresh_token);
    expect(renewed).toMatchObject({ status: 200, mission_id: two.mission_id });
    expect(await revoke(one.refresh_token)).toEqual({ status: 200 });
    expect(await f.get(one.mission_id)).toMatchObject({
      state: 'terminated',
      termination: { reason: 'revoked' },
    });
    expect(await f.refresh(one.refresh_token)).toMatchObject({
      status: 400,
      error: 'invalid_grant',
      mission_error: 'revoked',
    });
    expect((await f.call(one.access_token, 1)).status).toBe(401);
    expect(await revoke('unknown')).toEqual({ status: 200 });
    expect((await f.get(two.mission_id)).state).toBe('active');
    expect((await f.call(renewed.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
const neither = (r: Record<string, unknown>) => {
  expect(r).toMatchObject({ status: 400, error: 'invalid_grant' });
  expect(r).not.toHaveProperty('mission_error');
  expect(r).not.toHaveProperty('mission_refusal');
};
it('revokes the lineage on a replayed authorization code and refuses it with neither Mission member', async () => {
  const f = await setup('introspect', false);
  try {
    const other = await f.start();
    const { id, redeem } = await f.approve();
    const t = await redeem();
    expect(t).toMatchObject({ status: 200, mission_id: id });
    expect((await f.call(t.access_token, 1)).status).toBe(200);
    neither(await redeem());
    expect(await f.get(id)).toMatchObject({ state: 'terminated', termination: { reason: 'revoked' } });
    expect(await f.refresh(t.refresh_token)).toMatchObject({
      status: 400,
      error: 'invalid_grant',
      mission_error: 'revoked',
    });
    expect((await f.call(t.access_token, 1)).status).toBe(401);
    expect((await f.get(other.mission_id)).state).toBe('active');
  } finally {
    await f.close();
  }
});
it('revokes the lineage on a presented replaced refresh token and refuses it with neither Mission member', async () => {
  const f = await setup('introspect', false);
  try {
    f.as.control.rotate = true;
    const t = await f.start();
    const next = await f.refresh(t.refresh_token);
    expect(next).toMatchObject({ status: 200, mission_id: t.mission_id });
    expect(next.refresh_token).not.toBe(t.refresh_token);
    expect((await f.call(next.access_token, 1)).status).toBe(200);
    neither(await f.refresh(t.refresh_token));
    expect(await f.get(t.mission_id)).toMatchObject({
      state: 'terminated',
      termination: { reason: 'revoked' },
    });
    expect(await f.refresh(next.refresh_token)).toMatchObject({
      status: 400,
      error: 'invalid_grant',
      mission_error: 'revoked',
    });
    expect((await f.call(next.access_token, 1)).status).toBe(401);
  } finally {
    await f.close();
  }
});
it('keeps the recorded reason of an ended Mission when its code or replaced refresh token is replayed', async () => {
  const f = await setup('introspect', false);
  try {
    f.as.control.rotate = true;
    const one = await f.start();
    const first = await f.refresh(one.refresh_token);
    expect(await f.end(one.mission_id)).toEqual({ status: 204 });
    const ended = await f.get(one.mission_id);
    expect(ended).toMatchObject({ termination: { reason: 'revoked', cause: 'terminated' } });
    neither(await f.refresh(one.refresh_token));
    expect(await f.get(one.mission_id)).toEqual(ended);
    expect(first.refresh_token).toBeTruthy();
    // A Mission that expired keeps `expired` when its code is replayed.
    const { id, redeem } = await f.approve(60);
    expect(await redeem()).toMatchObject({ status: 200 });
    f.advance(61);
    neither(await redeem());
    expect(await f.get(id)).toMatchObject({ termination: { reason: 'expired' } });
  } finally {
    await f.close();
  }
});
it('challenges each resource refusal with an RFC 6750 error code or mission_denial and the metadata location, and the client learns a refused or ended Mission from the authorization server (@spec mission-base#challenge, mission-base#rs-enforcement, mission-base#gating, #2095, D1415)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, false);
    try {
      const location = `resource_metadata="${f.rs.url}/.well-known/oauth-protected-resource"`;
      const invalid = `Bearer error="invalid_token", ${location}`;
      const challenge = async (request: Promise<Response>) => {
        const res = await request;
        return [res.status, res.headers.get('www-authenticate')];
      };
      expect(await challenge(fetch(`${f.rs.url}/pay`, { method: 'POST' }))).toEqual([
        401,
        `Bearer ${location}`,
      ]);
      expect(await challenge(f.call('not-a-token', 1))).toEqual([401, invalid]);
      const w = await f.start();
      expect(await challenge(f.call(w.access_token, 50001))).toEqual([
        403,
        `Bearer error="insufficient_scope", ${location}`,
      ]);
      if (mode === 'introspect') {
        // A refused Mission: the resource server answers invalid_token alone. The
        // authorization server reports the refusal, and the grant stays usable.
        f.as.control.suspended.add(w.mission_id);
        expect(await challenge(f.call(w.access_token, 1))).toEqual([401, invalid]);
        expect(await f.refresh(w.refresh_token)).toEqual({
          status: 400,
          error: 'mission_refused',
          mission_refusal: 'suspended',
        });
        f.as.control.suspended.delete(w.mission_id);
        expect(await f.refresh(w.refresh_token)).toMatchObject({ status: 200, mission_id: w.mission_id });
      }
      expect((await f.end(w.mission_id)).status).toBe(204);
      // Under local validation the resource server learns the ending from the
      // issuer's notification; an inactive introspection response cannot say
      // whether the credential or the Mission ended.
      if (mode === 'local') f.rs.notify(f.as.url, w.mission_id);
      // An ended Mission takes precedence over the authority check, and the
      // challenge carries no Mission attribute.
      for (const amount of [1, 50001])
        expect(await challenge(f.call(w.access_token, amount))).toEqual([401, invalid]);
      // The client learns the ending and its reason from the authorization server.
      expect(await f.refresh(w.refresh_token)).toEqual({
        status: 400,
        error: 'invalid_grant',
        mission_error: 'revoked',
      });
    } finally {
      await f.close();
    }
  }
});
it('refuses only the Mission an ending notification names', async () => {
  const f = await setup('local', false);
  try {
    const one = await f.start(),
      two = await f.start();
    expect((await f.end(one.mission_id)).status).toBe(204);
    f.rs.notify(f.as.url, one.mission_id);
    expect((await f.call(one.access_token, 1)).status).toBe(401);
    expect((await f.call(two.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('introspects a token past its own exp as inactive while its Mission is active', async () => {
  const f = await setup('introspect', false);
  try {
    const introspect = (token: string) =>
      wire(f.meta.introspection_endpoint, basic('rs'), { token });
    const w = await f.start();
    expect(w.expires_in).toBe(60);
    expect(await introspect(w.access_token)).toMatchObject({
      status: 200,
      active: true,
      exp: f.now() + 60,
      mission: { issuer: f.as.url, id: w.mission_id },
      authorization_details: JSON.parse(f.detail(50000)),
    });
    f.advance(60);
    expect(await introspect(w.access_token)).toEqual({ status: 200, active: false });
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    expect((await f.get(w.mission_id)).state).toBe('active');
    const renewed = await f.refresh(w.refresh_token);
    expect(await introspect(renewed.access_token)).toMatchObject({ active: true });
    expect((await f.call(renewed.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('starts the Mission lifetime at approval rather than at the request or redemption', async () => {
  const f = await setup('local', false);
  try {
    const iso = (n: number) => new Date(n * 1000).toISOString();
    const verifier = randomBytes(32).toString('base64url');
    const { request_uri } = await f.par({ code_challenge: digest(verifier) });
    f.advance(7);
    const approvedAt = f.now();
    const { interaction } = await wire(
      `${f.meta.authorization_endpoint}?${new URLSearchParams({ request_uri })}`,
      basic('alice'),
    );
    const approved = await wire(f.meta.authorization_endpoint, basic('alice'), {
      interaction,
      decision: 'approve',
    });
    f.advance(11);
    const t = await f.send({
      grant_type: 'authorization_code',
      code: approved.code,
      code_verifier: verifier,
    });
    expect(t).toMatchObject({ status: 200, mission_expires_at: iso(approvedAt + 600) });
    // The run uses the fixed instant, not the host clock.
    expect(t.mission_expires_at).toBe('2026-01-15T09:10:07.000Z');
    expect(await f.get(t.mission_id)).toMatchObject({
      created_at: iso(approvedAt),
      expires_at: iso(approvedAt + 600),
    });
  } finally {
    await f.close();
  }
});
it('carries the mission claim, the granted entries and an exp within the Mission in each JWT', async () => {
  const f = await setup('local', false);
  try {
    const claims = async (token: string) =>
      (
        await jwtVerify(token, f.as.publicKey, {
          algorithms: ['EdDSA'],
          typ: 'at+jwt',
          issuer: f.as.url,
          audience: f.rs.url,
          currentDate: new Date(f.now() * 1000),
        })
      ).payload;
    const t = await f.start(30);
    const deadline = Date.parse(t.mission_expires_at) / 1000;
    expect(deadline).toBe(f.now() + 30);
    const reference = { issuer: f.as.url, id: t.mission_id };
    const first = await claims(t.access_token);
    expect(first.mission).toEqual(reference);
    expect(first.authorization_details).toEqual(JSON.parse(f.detail(50000)));
    expect(first.authorization_details).toEqual(t.authorization_details);
    expect(first.exp).toBeLessThanOrEqual(deadline);
    const narrowed = await f.narrow(t.access_token, 25000);
    const exchanged = await claims(narrowed.access_token);
    expect(exchanged.mission).toEqual(reference);
    expect(exchanged.authorization_details).toEqual(JSON.parse(f.detail(25000)));
    expect(exchanged.exp).toBeLessThanOrEqual(deadline);
    f.advance(20);
    const refreshed = await claims((await f.refresh(t.refresh_token)).access_token);
    expect(refreshed.mission).toEqual(reference);
    expect(refreshed.exp).toBeLessThanOrEqual(deadline);
  } finally {
    await f.close();
  }
});
it('answers a repeated DELETE with 204 and keeps the first termination', async () => {
  const f = await setup('local', false);
  try {
    const w = await f.start(30);
    expect((await f.get(w.mission_id)).state).toBe('active');
    expect((await f.end(w.mission_id)).status).toBe(204);
    const ended = await f.get(w.mission_id);
    expect(ended).toMatchObject({
      state: 'terminated',
      termination: { reason: 'revoked', terminated_at: new Date(f.now() * 1000).toISOString() },
    });
    f.advance(31);
    expect((await f.end(w.mission_id)).status).toBe(204);
    expect(await f.get(w.mission_id)).toEqual(ended);
    const ender = await f.credential('operator', 'mission:end');
    expect((await f.end(w.mission_id, ender)).status).toBe(204);
    expect(await f.get(w.mission_id)).toEqual(ended);
  } finally {
    await f.close();
  }
});
it('requires an independent expected account unless the task explicitly permits Approver selection', async () => {
  const f = await setup('local', false, true);
  try {
    const t = await f.start();
    const selected = { kind: 'approver-selects' } as const;
    expect(f.accept(t, selected).mission_subject).toEqual({ iss: f.as.url, sub: 'alice' });
    expect(() => f.accept(t, { kind: 'known', account: undefined })).toThrow('unconfirmed');
    expect(() => f.accept(t, { kind: 'known', account: { iss: f.as.url, sub: 'bob' } })).toThrow('unconfirmed');
    expect(() => f.accept({ ...t, mission_intent_hash: undefined }, selected)).toThrow('unconfirmed');
    for (const mission_subject of [undefined, { iss: f.as.url, sub: '' }, { iss: 'https://other.example', sub: 'alice' }])
      expect(() => f.accept({ ...t, mission_subject }, selected)).toThrow('unconfirmed');
  } finally {
    await f.close();
  }
});

it('refuses to use a first token response without mission_id or without a consistent confirmation', async () => {
  for (const profile of [false, true]) {
    const f = await setup('local', false, profile);
    try {
      type Response = Record<string, unknown>;
      const cases: [(r: Response) => Response, string][] = [
        [(r) => ({ ...r, mission_id: undefined }), 'no Mission'],
      ];
      if (profile)
        cases.push(
          [(r) => ({ ...r, mission_intent_hash: undefined }), 'unconfirmed'],
          [(r) => ({ ...r, mission_intent_hash: `sha-256:${digest('other')}` }), 'unconfirmed'],
          [(r) => ({ ...r, mission_subject: undefined }), 'unconfirmed'],
          [(r) => ({ ...r, mission_subject: { iss: f.as.url, sub: 'mallory' } }), 'unconfirmed'],
        );
      for (const [tamper, refusal] of cases) {
        f.as.control.tamper = tamper;
        const t = await (await f.approve()).redeem();
        expect(t).toMatchObject({ status: 200 });
        expect(() => f.accept(t)).toThrow(refusal);
        // The client does not use the tokens and revokes them.
        for (const token of [t.access_token, t.refresh_token])
          expect(await wire(f.meta.revocation_endpoint, basic('agent'), { token })).toEqual({
            status: 200,
          });
      }
      f.as.control.tamper = undefined;
      expect(f.accept(await f.start()).mission_id).toBeTruthy();
    } finally {
      await f.close();
    }
  }
});
it('applies the profile to every Mission by refusing a request without mission_intent', async () => {
  for (const profile of [false, true]) {
    const f = await setup('local', false, profile);
    try {
      expect(f.meta.mission_binding_profile_supported).toBe(profile || undefined);
      const challenge = { code_challenge: digest('verifier') };
      expect(await f.par(challenge)).toMatchObject({ status: 201 });
      expect(await f.par(challenge, ['mission_intent'])).toMatchObject(
        profile ? { status: 400, error: 'invalid_request' } : { status: 201 },
      );
    } finally {
      await f.close();
    }
  }
});
it('advertises mission_supported exactly where a request using only the base\'s members is accepted, each profile required for every Mission by its own members instead, and mission_record_endpoint in every configuration (@spec mission-base#metadata, mission-base#requesting, #2095, D1415)', async () => {
  const layers = [
    'mission_intent_supported',
    'mission_approval_ceremony_supported',
    'mission_commitments_supported',
    'mission_binding_profile_supported',
  ];
  const configurations = [
    { name: 'base', schema: false, profile: false, external: false },
    { name: 'external input', schema: false, profile: false, external: true },
    { name: 'schema', schema: true, profile: false, external: false },
    { name: 'profile', schema: false, profile: true, external: false },
  ];
  for (const { name, schema, profile, external } of configurations) {
    const f = await setup('local', schema, profile, external);
    try {
      expect(f.meta.mission_record_endpoint, name).toBe(`${f.as.url}/missions`);
      // Ordinary OAuth parameters, mission_expires_in and authorization_details only.
      const request = (client: string) =>
        wire(f.meta.pushed_authorization_request_endpoint, basic(client), {
          response_type: 'code',
          client_id: client,
          resource: f.rs.url,
          code_challenge_method: 'S256',
          code_challenge: digest(randomBytes(32).toString('base64url')),
          mission_expires_in: '600',
          authorization_details: f.detail(50000),
        });
      const accepted = (await request('worker')).status === 201;
      expect(declares(f.meta, 'base'), name).toBe(accepted);
      expect(accepted, name).toBe(!schema && !profile);
      // A requirement for one client is part of its registration, not discovery.
      if (external) expect(await request('agent')).toEqual({ status: 400, error: 'invalid_request' });
      expect(declares(f.meta, 'profile'), name).toBe(profile);
      expect(declares(f.meta, 'schema'), name).toBe(schema);
      for (const member of layers) expect(f.meta[member], `${name} ${member}`).toBe(profile || undefined);
      // The Mission and profile members each server advertises.
      const advertised = Object.keys(f.meta)
        .filter((k) => k.startsWith('mission_') || k.startsWith('example_'))
        .sort();
      if (accepted) expect(advertised, name).toEqual(['mission_record_endpoint', 'mission_supported']);
      // An external profile required for every Mission: its own member alone.
      if (schema) expect(advertised, name).toEqual(['example_schema_profile_supported', 'mission_record_endpoint']);
      // A request under the profile the server declares is accepted.
      if (profile || schema) expect(await f.par({ code_challenge: digest('verifier') }), name).toMatchObject({ status: 201 });
    } finally {
      await f.close();
    }
  }
});
it('refuses a signed read whose nonce is not 16 to 128 ASCII letters, digits, hyphens or underscores', async () => {
  const f = await setup('local', false, true);
  const mime = 'application/mission-status-response+jwt';
  try {
    const id = (await f.start()).mission_id;
    const read = (nonce: string) =>
      fetch(f.path(id), {
        headers: { authorization: f.reader, accept: mime, 'Mission-Nonce': nonce },
      });
    for (const nonce of [
      'a'.repeat(15),
      'a'.repeat(129),
      `${'a'.repeat(15)}é`,
      `${'a'.repeat(15)}.`,
    ]) {
      const res = await read(nonce);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: 'invalid_request' });
    }
    for (const nonce of ['aZ09-_aZ09-_aZ09', 'x'.repeat(128)]) {
      const res = await read(nonce);
      expect(res.status).toBe(200);
      const { payload } = await jwtVerify(await res.text(), f.as.publicKey, {
        algorithms: ['EdDSA'],
        typ: 'mission-status-response+jwt',
        issuer: f.as.url,
        currentDate: new Date(f.now() * 1000),
      });
      expect(payload.nonce).toBe(nonce);
    }
  } finally {
    await f.close();
  }
});
it('refuses a signed read without an endpoint token carrying mission:read', async () => {
  const f = await setup('local', false, true);
  const mime = 'application/mission-status-response+jwt';
  try {
    const w = await f.start();
    const read = (authorization?: string, key = w.mission_id) =>
      fetch(f.path(key), {
        headers: {
          ...(authorization ? { authorization } : {}),
          accept: mime,
          'Mission-Nonce': randomBytes(20).toString('base64url'),
        },
      });
    const ender = await f.credential('operator', 'mission:end');
    for (const key of [w.mission_id, 'absent']) {
      const res = await read(ender, key);
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: 'insufficient_scope' });
      expect(res.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
    }
    const anonymous = await read();
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers.get('www-authenticate')).not.toContain('error=');
    const payment = await read(`Bearer ${w.access_token}`);
    expect(payment.status).toBe(401);
    expect(payment.headers.get('www-authenticate')).toContain('error="invalid_token"');
    expect((await read(basic('record-reader'))).status).toBe(401);
    const res = await read(f.reader);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe(mime);
  } finally {
    await f.close();
  }
});
// The external client's check before it uses a first token response is
// `confirmed` in client.ts.
it('discards a first response whose signed-input confirmation is absent or names another input or Mission, revoking its tokens unused (@spec mission-base#extension-points, mission-base#requesting, #2095, D1422)', async () => {
  const f = await setup('introspect', false, false, true);
  try {
    // PAR, Alice's approval and redemption, step by step.
    const run = async (limit: number) => {
      const verifier = randomBytes(32).toString('base64url');
      const signed = await f.signedInput(digest(verifier), 600, limit);
      const par = await f.push(signed.request);
      expect(par).toMatchObject({ status: 201 });
      const shown = await f.open(par.request_uri, 'alice');
      const confirmation = await f.decide(shown.interaction, 'alice');
      const t = await f.send({ grant_type: 'authorization_code', code: confirmation.code, code_verifier: verifier });
      expect(t).toMatchObject({ status: 200 });
      return { signed, shown, confirmation, t };
    };
    // The client never presents an unconfirmed token to the resource. It
    // revokes both tokens, which ends the Mission the server created.
    const discard = async (t: Record<string, string>, id: string) => {
      for (const token of [t.access_token, t.refresh_token])
        expect(await wire(f.meta.revocation_endpoint, basic('agent'), { token })).toEqual({ status: 200 });
      expect(await wire(f.meta.introspection_endpoint, basic('rs'), { token: t.access_token })).toEqual({
        status: 200,
        active: false,
      });
      expect(await f.get(id)).toMatchObject({ state: 'terminated', termination: { cause: 'lineage_revoked' } });
    };
    // Control: a server that processes the signed input confirms it.
    const good = await run(50000);
    expect(confirmed(good.confirmation, good.t, f.as.url, good.signed.input)).toBe(true);
    // A server that ignores the signed input admits 90000, above its 75000
    // ceiling, and answers a base success with no confirmation of the input.
    f.as.control.ignoreInput = true;
    const ignored = await run(90000);
    expect(ignored.shown.input).toBeUndefined();
    expect(ignored.confirmation).toEqual({ status: 200, id: ignored.t.mission_id, code: expect.any(String) });
    expect(ignored.t).toMatchObject({ mission_id: ignored.confirmation.id, authorization_details: JSON.parse(f.detail(90000)) });
    expect(confirmed(ignored.confirmation, ignored.t, f.as.url, ignored.signed.input)).toBe(false);
    await discard(ignored.t, ignored.confirmation.id);
    f.as.control.ignoreInput = false;
    // A confirmation of another request's input and Mission.
    const [one, two] = await Promise.all([run(50000), run(40000)]);
    expect(confirmed(two.confirmation, two.t, f.as.url, two.signed.input)).toBe(true);
    expect(confirmed(two.confirmation, one.t, f.as.url, one.signed.input)).toBe(false);
    // Each term on its own: another input's digest, and another issuer.
    expect(confirmed(two.confirmation, two.t, f.as.url, one.signed.input)).toBe(false);
    expect(confirmed(two.confirmation, two.t, 'https://other.example', two.signed.input)).toBe(false);
    await discard(one.t, one.confirmation.id);
    // A token response that names another Mission than the one confirmed.
    f.as.control.tamper = (r) => ({ ...r, mission_id: two.confirmation.id });
    const swapped = await run(50000);
    f.as.control.tamper = undefined;
    expect(swapped.t.mission_id).toBe(two.confirmation.id);
    expect(confirmed(swapped.confirmation, swapped.t, f.as.url, swapped.signed.input)).toBe(false);
    await discard(swapped.t, swapped.confirmation.id);
    // Discarding never touches the Mission that the response misnamed.
    expect((await f.get(two.confirmation.id)).state).toBe('active');
  } finally {
    await f.close();
  }
});
it('refuses a signed input whose approval context is wrong for its issuer or unsupported, and issues nothing on an attested instruction until the user it names approves at the authorization server (D1422)', async () => {
  const f = await setup('local', false, false, true);
  try {
    const verifier = randomBytes(32).toString('base64url');
    const sign = (approval_context: string) =>
      f.signedInput(digest(verifier), 600, 50000, {
        intent: { intent_id: randomBytes(16).toString('hex'), approval_context },
      });
    const refused = { status: 400, error: 'invalid_request' };
    // Wrong for this issuer: the configured issuer is a host that attests an
    // instruction. Explicit consent is given at the Intent Issuer's own
    // interface (draft-chen-oauth-agent-intent-token-05, Section 2.2).
    expect(await f.push((await sign('explicit_consent_ui')).request)).toEqual(refused);
    // Unsupported: this server implements no device-attestation profile and
    // knows no other value (Section 5, step 4).
    for (const context of ['device_attested_instruction', 'example_unknown'])
      expect(await f.push((await sign(context)).request)).toEqual(refused);
    // An attested instruction: PAR answers with a request_uri and nothing else.
    const signed = await sign('attested_instruction');
    const par = await f.push(signed.request);
    expect(par).toEqual({ status: 201, request_uri: expect.any(String), expires_in: 60 });
    // The instruction alone obtains no token: not by Pattern A exchange, and
    // not by another user's approval.
    const intentToken = String(decodeJwt(signed.request).intent_token);
    expect(
      await f.send({
        grant_type: exchange,
        subject_token_type: 'urn:ietf:params:oauth:token-type:intent_token',
        subject_token: intentToken,
      }),
    ).toEqual(refused);
    expect(await f.open(par.request_uri, 'bob')).toEqual({ status: 403 });
    // Alice decides at the authorization server. Her denial stands when retried.
    const shown = await f.open(par.request_uri, 'alice');
    expect(shown.input).toBe(signed.input);
    expect(await f.decide(shown.interaction, 'alice', 'deny')).toEqual({ status: 403, error: 'access_denied' });
    expect(await f.decide(shown.interaction, 'alice')).toEqual({ status: 403, error: 'access_denied' });
    // Control: her approval creates the Mission and the record names her.
    const again = await sign('attested_instruction');
    const opened = await f.open((await f.push(again.request)).request_uri, 'alice');
    const approved = await f.decide(opened.interaction, 'alice');
    expect(approved).toMatchObject({ status: 200, issuer: f.as.url, input: again.input });
    expect(await f.get(approved.id)).toMatchObject({ sub: 'alice', decision: { approver: 'alice', input: again.input } });
  } finally {
    await f.close();
  }
});
it('holds the external cumulative limit across refresh and exchange with mission_refused while the Mission continues, and an unavailable limit check issues and releases nothing (@spec mission-base#gating, #2095, D1422)', async () => {
  const f = await setup('local', false, false, true);
  try {
    const verifier = randomBytes(32).toString('base64url');
    // The external extension's private claim: 60000 across every token under
    // the input's intent_id, beside the 75000 ceiling per Mission entry.
    const limited = (limit: number, cumulative: number, overrides = {}) =>
      f.signedInput(digest(verifier), 600, limit, { example_cumulative_max_minor: cumulative, ...overrides });
    // An entry above the cumulative limit is refused at PAR.
    expect(await f.push((await limited(50000, 40000)).request)).toEqual({
      status: 400,
      error: 'invalid_authorization_details',
    });
    // Step-up is the extension's own check, and the fixture does not implement
    // it. The closed type refuses any extra member, so an input listing
    // return_to_user_actions is refused at PAR, never issued silently.
    const stepUp = [{ ...JSON.parse(f.detail(75000))[0], return_to_user_actions: ['pay'] }];
    expect(await f.push((await limited(25000, 60000, { authorization_details: stepUp })).request)).toEqual({
      status: 400,
      error: 'invalid_request',
    });
    const par = await f.push((await limited(25000, 60000)).request);
    const shown = await f.open(par.request_uri, 'alice');
    const { code, id } = await f.decide(shown.interaction, 'alice');
    // 25000 reserved.
    const first = await f.send({ grant_type: 'authorization_code', code, code_verifier: verifier });
    expect(first).toMatchObject({ status: 200, mission_id: id });
    // The check is unavailable: no token, no Mission member, nothing consumed.
    const unavailable = { status: 503, error: 'temporarily_unavailable' };
    f.as.control.ledger = false;
    expect(await f.refresh(first.refresh_token)).toEqual(unavailable);
    expect(await f.narrow(first.access_token, 1)).toEqual(unavailable);
    f.as.control.ledger = true;
    // The same refresh token refreshes, and the first reservation still counts:
    // 50000 reserved, so exactly 10000 remains.
    const second = await f.refresh(first.refresh_token);
    expect(second).toMatchObject({ status: 200, mission_id: id });
    const refused = { status: 400, error: 'mission_refused', mission_refusal: 'example_cumulative_limit' };
    const exchangeRefused = { status: 400, error: 'invalid_request', mission_refusal: 'example_cumulative_limit' };
    const ask = (n: number) =>
      f.send({ grant_type: 'refresh_token', refresh_token: first.refresh_token, authorization_details: f.detail(n) });
    expect(await f.refresh(first.refresh_token)).toEqual(refused);
    expect(await ask(10001)).toEqual(refused);
    expect(await f.narrow(second.access_token, 10001)).toEqual(exchangeRefused);
    // A refusal kept the refresh token: it obtains the remaining 10000.
    const last = await ask(10000);
    expect(last).toMatchObject({ status: 200, mission_id: id, authorization_details: JSON.parse(f.detail(10000)) });
    expect(await ask(1)).toEqual(refused);
    expect(await f.narrow(last.access_token, 1)).toEqual(exchangeRefused);
    // The Mission continues, and tokens already issued remain usable.
    expect((await f.get(id)).state).toBe('active');
    expect((await f.call(second.access_token, 25000)).status).toBe(200);
    expect((await f.call(last.access_token, 10000)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('a reissued input under the same intent_id gets no second approval on retry, cannot restart the cumulative limit and cannot revive ended work (D1422)', async () => {
  const f = await setup('local', false, false, true);
  try {
    const verifier = randomBytes(32).toString('base64url');
    const mandate = randomBytes(16).toString('hex');
    // The host reissues the input: the same intent_id under a new jti
    // (draft-chen-oauth-agent-intent-token-05, Section 2.2).
    const reissue = (cumulative: number) =>
      f.signedInput(digest(verifier), 600, 25000, {
        intent: { intent_id: mandate, approval_context: 'attested_instruction' },
        example_cumulative_max_minor: cumulative,
      });
    const refused = { status: 400, error: 'invalid_request' };
    // A retry: the original and a reissued input are both pending.
    const original = await reissue(60000),
      retried = await reissue(60000);
    expect(retried.instance).not.toBe(original.instance);
    const first = await f.open((await f.push(original.request)).request_uri, 'alice');
    const second = await f.open((await f.push(retried.request)).request_uri, 'alice');
    const approved = await f.decide(first.interaction, 'alice');
    expect(approved).toMatchObject({ status: 200, input: original.input });
    const denied = { status: 403, error: 'access_denied' };
    expect(await f.decide(second.interaction, 'alice')).toEqual(denied);
    expect(await f.decide(second.interaction, 'alice')).toEqual(denied);
    // 25000 of 60000 reserved.
    const t = await f.send({ grant_type: 'authorization_code', code: approved.code, code_verifier: verifier });
    expect(t).toMatchObject({ status: 200, mission_id: approved.id });
    // A reissued input with a larger limit opens nothing beside the work.
    expect(await f.push((await reissue(1000000)).request)).toEqual(refused);
    // The limit is unchanged: one more 25000 fits and the next does not.
    expect(await f.refresh(t.refresh_token)).toMatchObject({ status: 200, mission_id: approved.id });
    expect(await f.refresh(t.refresh_token)).toEqual({
      status: 400,
      error: 'mission_refused',
      mission_refusal: 'example_cumulative_limit',
    });
    // The operator ends the work, and a reissued input does not revive it.
    expect((await f.end(approved.id)).status).toBe(204);
    expect(await f.push((await reissue(60000)).request)).toEqual(refused);
    expect(await f.refresh(t.refresh_token)).toEqual({ status: 400, error: 'invalid_grant', mission_error: 'revoked' });
  } finally {
    await f.close();
  }
});
it('refuses an invented work reference at the resource and in a Mission request (D1422)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, true);
    try {
      const w = await f.start();
      // Clients do not invent work_id values (draft-liu-oauth-authorization-schemas-01,
      // Section 3.3). A task carrying one the AS never assigned fails.
      const invented = randomBytes(20).toString('base64url');
      const res = await f.call(w.access_token, 100, invented);
      expect(res.status).toBe(403);
      expect(res.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
      expect((await f.call(w.access_token, 100, w.work_id)).status).toBe(200);
      // Nor can a Mission request propose one: the AS assigns it at approval.
      expect(await f.par({ code_challenge: 'example', work_id: invented })).toEqual({
        status: 400,
        error: 'invalid_request',
      });
    } finally {
      await f.close();
    }
  }
});
it('refuses a changed merchant at the resource as well as at the exchange (D1422)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, true);
    try {
      const w = await f.start();
      // The authorization server refuses to narrow the work to another merchant.
      expect(await f.narrow(w.access_token, 100, { merchant: 'other' })).toMatchObject({
        status: 400,
        error: 'invalid_authorization_details',
      });
      // The resource refuses a task for another merchant under a token for
      // `shop`, with the right work reference and an amount that fits.
      const res = await f.call(w.access_token, 100, w.work_id, { merchant: 'other' });
      expect(res.status).toBe(403);
      expect(res.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
      expect((await f.call(w.access_token, 100, w.work_id)).status).toBe(200);
    } finally {
      await f.close();
    }
  }
});
it('enriches a merchant alias to its canonical identifier before approval, and the disclosure, record, token and resource carry the canonical value (D1422)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, true);
    try {
      f.as.control.aliases = { 'Example Shop': 'shop' };
      const verifier = randomBytes(32).toString('base64url');
      const request = (merchant: string) =>
        f.par({ code_challenge: digest(verifier), authorization_details: f.detail(50000, { merchant }) });
      const submitted = JSON.parse(f.detail(50000, { merchant: 'Example Shop' }))[0];
      const canonical = JSON.parse(f.detail(50000));
      // An alias the server does not know resolves to nothing.
      expect(await request('Other Shop')).toEqual({ status: 400, error: 'invalid_authorization_details' });
      const par = await request('Example Shop');
      expect(par).toMatchObject({ status: 201 });
      // The manager sees the canonical entry beside the submitted one, and
      // approves the canonical entry.
      const shown = await f.open(par.request_uri, 'manager');
      expect(shown.entry).toEqual(canonical[0]);
      expect(shown.submitted).toEqual(submitted);
      const approved = await f.decide(shown.interaction, 'manager');
      const t = await f.send({ grant_type: 'authorization_code', code: approved.code, code_verifier: verifier });
      expect(t).toMatchObject({ status: 200, mission_id: approved.id, authorization_details: canonical });
      // The record keeps the approved canonical entry and what was submitted.
      expect(await f.get(approved.id)).toMatchObject({
        authority_set: canonical,
        decision: { approver: 'manager', submitted },
      });
      // The token carries the canonical entry, signed or by introspection.
      const carried =
        mode === 'local'
          ? decodeJwt(t.access_token)
          : await wire(f.meta.introspection_endpoint, basic('rs'), { token: t.access_token });
      expect(carried.authorization_details).toEqual(canonical);
      // The resource enforces the canonical value: a task naming the alias fails.
      expect((await f.call(t.access_token, 100, t.work_id, { merchant: 'Example Shop' })).status).toBe(403);
      expect((await f.call(t.access_token, 100, t.work_id)).status).toBe(200);
    } finally {
      await f.close();
    }
  }
});
it('reuses a cached introspection response only while its age is under the bound, never resets that age on a hit, and refuses past it when introspection is unavailable (@spec mission-base#window, #2095, D1422)', async () => {
  const f = await setup('introspect', false, false, false, { cache: 20 });
  try {
    const w = await f.start();
    // Observed active at T0 and kept.
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    // The Mission ends at the AS and the resource is not told. A fresh lookup
    // would report the token inactive, so each 200 below is a cache hit.
    f.advance(10);
    expect((await f.end(w.mission_id)).status).toBe(204);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    f.advance(9);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    // Age 20 from the observation: the hits at 10 and 19 did not reset it.
    f.advance(1);
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    // Past the bound with introspection unavailable, the resource refuses.
    const v = await f.start();
    expect((await f.call(v.access_token, 1)).status).toBe(200);
    f.as.control.online = false;
    f.advance(19);
    expect((await f.call(v.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect((await f.call(v.access_token, 1)).status).toBe(401);
    f.as.control.online = true;
    expect((await f.call(v.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('bounds the reuse of a cached or relayed introspection response by the acceptance window where the cache bound is longer (@spec mission-base#window, Stage 3 W1a review)', async () => {
  const f = await setup('introspect', false, false, false, { window: 120, cache: 300, relay: true });
  try {
    f.as.control.ttl = 300;
    // Observed active and kept; the Mission then ends at the AS, and the
    // resource is not told, so each 200 below relies on the kept observation.
    const w = await f.start();
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    expect((await f.end(w.mission_id)).status).toBe(204);
    f.advance(119);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    // Age 120, the window: under the cache bound and the token's exp, the
    // kept response establishes nothing, and a fresh one reports the ending.
    f.advance(1);
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    // An intermediate cache's copy of another consumer's response, served
    // with its Age: the same bound.
    const v = await f.start();
    expect(await f.prime(v.access_token)).toMatchObject({ status: 200, active: true });
    expect((await f.end(v.mission_id)).status).toBe(204);
    f.advance(119);
    f.relay.hold = true;
    expect((await f.call(v.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect((await f.call(v.access_token, 1)).status).toBe(401);
    f.relay.hold = false;
  } finally {
    await f.close();
  }
});
it('counts a cached introspection response\'s age from the authorization server\'s observation, through transit and an intermediate cache (@spec mission-base#window, #2095, D1422)', async () => {
  const f = await setup('introspect', false, false, false, { cache: 20, relay: true });
  try {
    // Transit: the response reaches the resource 15 seconds after the AS observed.
    const w = await f.start();
    f.relay.delay = 15;
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    f.relay.delay = 0;
    f.as.control.online = false;
    f.advance(4);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    f.as.control.online = true;
    // An intermediate cache keeps another consumer's response and serves it
    // to the resource 15 seconds later, with Age.
    const v = await f.start();
    expect(await f.prime(v.access_token)).toMatchObject({ status: 200, active: true });
    f.advance(15);
    f.relay.hold = true;
    expect((await f.call(v.access_token, 1)).status).toBe(200);
    f.advance(4);
    expect((await f.call(v.access_token, 1)).status).toBe(200);
    // Age 20: the kept copy is too old to establish anything.
    f.advance(1);
    expect((await f.call(v.access_token, 1)).status).toBe(401);
    f.relay.hold = false;
    expect((await f.call(v.access_token, 1)).status).toBe(200);
    // A kept copy with only the AS's Date, then one with only Age: either
    // alone dates the observation.
    for (const headers of ['date', 'age'] as const) {
      const u = await f.start();
      expect(await f.prime(u.access_token)).toMatchObject({ status: 200, active: true });
      f.advance(15);
      Object.assign(f.relay, { hold: true, headers });
      expect((await f.call(u.access_token, 1)).status).toBe(200);
      f.advance(4);
      expect((await f.call(u.access_token, 1)).status).toBe(200);
      f.advance(1);
      expect((await f.call(u.access_token, 1)).status).toBe(401);
      Object.assign(f.relay, { hold: false, headers: 'both' });
    }
  } finally {
    await f.close();
  }
});
it('stops relying on a Mission at once when told it ended, and a cached or relayed active response observed before never restores it (@spec mission-base#window, #2095, D1422)', async () => {
  const f = await setup('introspect', false, false, false, { cache: 20, relay: true });
  try {
    const one = await f.start(),
      two = await f.start();
    // A second token of W1 that only the intermediate cache has seen.
    const later = await f.refresh(one.refresh_token);
    expect(await f.prime(later.access_token)).toMatchObject({ status: 200, active: true });
    for (const t of [one, two]) expect((await f.call(t.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect((await f.end(one.mission_id)).status).toBe(204);
    f.rs.notify(f.as.url, one.mission_id);
    // At once, although the resource's cached response is one second old.
    expect((await f.call(one.access_token, 1)).status).toBe(401);
    // A relayed active response from before the end restores nothing.
    f.relay.hold = true;
    expect((await f.call(later.access_token, 1)).status).toBe(401);
    f.advance(5);
    for (const t of [one, later]) expect((await f.call(t.access_token, 1)).status).toBe(401);
    expect((await f.call(two.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('after the cutoff a kept work instance or an evidence reference of ended work authorizes no next task (D1422)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, true, false, false, mode === 'introspect' ? { cache: 20 } : {});
    try {
      const one = await f.start();
      // A task under W1. The resource keeps the instance: in the signed token,
      // or as a cached introspection response.
      expect((await f.call(one.access_token, 100, one.work_id)).status).toBe(200);
      const before = await f.get(one.mission_id);
      f.advance(1);
      expect((await f.report(one.mission_id, 'completed', 'agent')).status).toBe(204);
      // Inside the window the kept instance still answers.
      expect((await f.call(one.access_token, 100, one.work_id)).status).toBe(200);
      // At the cutoff, the token's exp or the cache bound, it answers nothing.
      f.advance(mode === 'local' ? 59 : 19);
      expect((await f.call(one.access_token, 100, one.work_id)).status).toBe(401);
      // The work_id, the record and the audit link remain record locators
      // (draft-liu-oauth-authorization-schemas-01, Section 8).
      expect(await f.get(one.mission_id)).toMatchObject({
        state: 'terminated',
        work_id: one.work_id,
        authority_set: before.authority_set,
        decision: before.decision,
        termination: { cause: 'completed' },
      });
      expect(await f.audit(one.access_token)).toMatchObject({ status: 200, id: one.mission_id });
      // None of them authorizes the next task.
      expect(await f.refresh(one.refresh_token)).toEqual({ status: 400, error: 'invalid_grant', mission_error: 'revoked' });
      expect(await f.narrow(one.access_token, 100)).toEqual({
        status: 400,
        error: 'invalid_request',
        mission_error: 'revoked',
      });
      expect(await f.par({ code_challenge: 'example', work_id: one.work_id })).toEqual({
        status: 400,
        error: 'invalid_request',
      });
      const two = await f.start();
      expect((await f.call(two.access_token, 100, one.work_id)).status).toBe(403);
      expect((await f.call(two.access_token, 100, two.work_id)).status).toBe(200);
    } finally {
      await f.close();
    }
  }
});
it('accepts an access token signed with EdDSA or RS256 through the issuer\'s JWKS, and refuses alg none and an algorithm outside its configured set (@spec mission-base#rs-enforcement, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  try {
    const location = `resource_metadata="${f.rs.url}/.well-known/oauth-protected-resource"`;
    // The issuer publishes an Ed25519, an RSA and a P-256 key.
    const jwks = await fetch(f.meta.jwks_uri).then((r) => r.json());
    expect(jwks.keys.map((k: { alg: string }) => k.alg).sort()).toEqual(['ES256', 'EdDSA', 'RS256']);
    const w = await f.start();
    expect(decodeProtectedHeader(w.access_token)).toMatchObject({ alg: 'EdDSA', kid: 'ed' });
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    // RS256, which RFC 9068 Section 2.1 requires the resource to accept.
    f.as.control.alg = 'RS256';
    const rsa = await f.refresh(w.refresh_token);
    expect(decodeProtectedHeader(rsa.access_token)).toMatchObject({ alg: 'RS256', kid: 'rs' });
    expect((await f.call(rsa.access_token, 1)).status).toBe(200);
    // ES256 under a key the issuer publishes: only the algorithm is outside the set.
    f.as.control.alg = 'ES256';
    const ec = await f.refresh(w.refresh_token);
    expect(decodeProtectedHeader(ec.access_token)).toMatchObject({ alg: 'ES256', kid: 'es' });
    const outside = await f.call(ec.access_token, 1);
    expect([outside.status, outside.headers.get('www-authenticate')]).toEqual([
      401,
      `Bearer error="invalid_token", ${location}`,
    ]);
    // The RS256 token's claims and header with alg none and no signature.
    const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
    const unsigned = `${part({ alg: 'none', typ: 'at+jwt' })}.${part(decodeJwt(rsa.access_token))}.`;
    const none = await f.call(unsigned, 1);
    expect([none.status, none.headers.get('www-authenticate')]).toEqual([
      401,
      `Bearer error="invalid_token", ${location}`,
    ]);
    // The signed tokens stay accepted.
    expect((await f.call(rsa.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('applies the acceptance window to local validation with no expiry leeway: a token lifetime up to the window is accepted until its exp and refused at it, a longer one is refused, and a positive tolerance is refused at construction (@spec mission-base#window, #2095, D1422, D1424, D1438)', async () => {
  // A 300-second window.
  const f = await setup('local', false, false, false);
  try {
    // A 60-second token: accepted until its exp, refused at it.
    const w = await f.start();
    const issued = decodeJwt(w.access_token);
    expect(issued.exp! - issued.iat!).toBe(60);
    f.advance(59);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect(f.now()).toBe(issued.exp);
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    // No positive expiry leeway is configurable.
    for (const tolerance of [1, 30, 280])
      await expect(payments(f.as.url, f.as.jwks, f.now, 'local', false, { tolerance })).rejects.toThrow('tolerance');
    // A 300-second token: accepted until its exp, refused at it.
    f.as.control.ttl = 300;
    const full = await f.start(900);
    const claims = decodeJwt(full.access_token);
    expect(claims.exp! - claims.iat!).toBe(300);
    expect((await f.call(full.access_token, 1)).status).toBe(200);
    f.advance(299);
    expect((await f.call(full.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect(f.now()).toBe(claims.exp);
    expect((await f.call(full.access_token, 1)).status).toBe(401);
    // A 301-second token exceeds the window and is refused at once.
    f.as.control.ttl = 301;
    const long = await f.refresh(full.refresh_token);
    const over = decodeJwt(long.access_token);
    expect(over.exp! - over.iat!).toBe(301);
    expect((await f.call(long.access_token, 1)).status).toBe(401);
  } finally {
    await f.close();
  }
  // A window configured below 300 seconds bounds the lifetime the same way.
  const g = await setup('local', false, false, false, { window: 120 });
  try {
    const short = await g.start();
    expect((await g.call(short.access_token, 1)).status).toBe(200);
    g.as.control.ttl = 300;
    const long = await g.refresh(short.refresh_token);
    expect((await g.call(long.access_token, 1)).status).toBe(401);
    // No configuration exceeds the base's 300 seconds.
    await expect(payments(g.as.url, g.as.jwks, g.now, 'local', false, { window: 301 })).rejects.toThrow('window');
  } finally {
    await g.close();
  }
});
// The client's decisions, observed through proxies in front of the
// authorization server and the resource. The client discovers the
// authorization server through its proxy, so it reaches every endpoint there;
// the approval channel and the test's own reads go direct.
async function through(f: Awaited<ReturnType<typeof setup>>) {
  const asp = await proxy(f.as.url);
  const rsp = await proxy(f.rs.url);
  const meta = await discover(asp.url);
  expect(meta.issuer).toBe(f.as.url);
  expect(meta.token_endpoint).toBe(`${asp.url}/token`);
  const c = client(meta, f.rs.url, basic('agent'));
  // A Mission request for 50000, which Alice approves.
  const begin = async (options: Partial<WorkOptions> = {}) => {
    const w = work(c, {
      client_id: 'agent',
      rs: rsp.url,
      details: f.detail(50000),
      approve: async (request_uri) =>
        (await f.decide((await f.open(request_uri, 'alice')).interaction, 'alice')).code,
      ...options,
    });
    return { w, t: await w.begin() };
  };
  return {
    asp,
    rsp,
    c,
    begin,
    close: async () => {
      await asp.close();
      await rsp.close();
    },
  };
}
// Rewrites the first token response, as a server that ignores the Mission
// request or an extension would answer.
const first =
  (edit: (body: Record<string, unknown>) => Record<string, unknown>) => (seen: Seen, reply: Reply) =>
    seen.path === '/token' && seen.fields.grant_type === 'authorization_code' ? json(reply, edit) : undefined;
it('never uses a first token response without mission_id or with an altered confirmation for the work: no resource call carries its token (@spec mission-base#extension-points, mission-base#requesting, #2095, D1422, D1424)', async () => {
  for (const profile of [false, true]) {
    const f = await setup('local', false, profile);
    const h = await through(f);
    try {
      const request: Record<string, string> = profile ? { mission_intent: f.fields().mission_intent } : {};
      const confirm = (t: Record<string, unknown>) => {
        f.accept(t);
      };
      const cases: ((r: Record<string, unknown>) => Record<string, unknown>)[] = [
        (r) => ({ ...r, mission_id: undefined }),
      ];
      if (profile)
        cases.push(
          (r) => ({ ...r, mission_intent_hash: `sha-256:${digest('other')}` }),
          (r) => ({ ...r, mission_subject: { iss: f.as.url, sub: 'mallory' } }),
        );
      for (const edit of cases) {
        h.asp.control.rewrite = first(edit);
        const { w, t } = await h.begin({ request, confirm });
        h.asp.control.rewrite = undefined;
        expect(t).toMatchObject({ status: 200, access_token: expect.any(String) });
        // Asked to pay, the client calls nothing with that token.
        const outcome = await w.pay(1);
        expect(h.rsp.log.filter((x) => x.authorization === `Bearer ${t.access_token}`)).toEqual([]);
        expect(outcome).toEqual({ status: 0 });
        expect(w.phase).toBe('discarded');
      }
      expect(h.rsp.log).toEqual([]);
      // Control: a confirmed first response is used for the work.
      const { w, t } = await h.begin({ request, confirm });
      expect(await w.pay(1)).toEqual({ status: 200 });
      expect(h.rsp.log.map((x) => x.authorization)).toEqual([`Bearer ${t.access_token}`]);
    } finally {
      await h.close();
      await f.close();
    }
  }
});
it('revokes at the revocation endpoint the tokens of a first token response it will not use, so the authorization server reports them inactive (@spec mission-base#requesting, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  const h = await through(f);
  try {
    h.asp.control.rewrite = first((r) => ({ ...r, mission_id: undefined }));
    const { w, t } = await h.begin();
    h.asp.control.rewrite = undefined;
    // The authorization server's own view: the access token is inactive and the
    // refresh token's lineage, with its Mission, has ended.
    expect(await wire(f.meta.introspection_endpoint, basic('rs'), { token: t.access_token })).toEqual({
      status: 200,
      active: false,
    });
    expect(await f.refresh(t.refresh_token)).toEqual({ status: 400, error: 'invalid_grant', mission_error: 'revoked' });
    // Both through RFC 7009 at the advertised endpoint, under the client's authentication.
    const revoked = h.asp.log.filter((x) => x.path === '/revoke');
    expect(revoked.map((x) => [x.fields.token, x.authorization, x.status])).toEqual([
      [t.access_token, basic('agent'), 200],
      [t.refresh_token, basic('agent'), 200],
    ]);
    expect(w.phase).toBe('discarded');
  } finally {
    await h.close();
    await f.close();
  }
});
it('carries authorization_details in every request it sends with mission_expires_in, and sends no such request without them (@spec mission-base#requesting, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  const h = await through(f);
  try {
    const { w } = await h.begin();
    const started = w.phase;
    // A resource asks for a Mission-bound token: the client sends a new Mission request.
    h.rsp.control.rewrite = (seen, reply) =>
      seen.path === '/pay'
        ? { ...reply, status: 401, headers: new Headers({ 'www-authenticate': 'Bearer error="invalid_token", mission_denial="mission_required"' }), body: '' }
        : undefined;
    const remedied = await w.pay(1);
    // Asked for a Mission request without them, the client sends nothing.
    const without = await h.c.push({
      response_type: 'code',
      client_id: 'agent',
      resource: f.rs.url,
      code_challenge_method: 'S256',
      code_challenge: digest('verifier'),
      mission_expires_in: '600',
    });
    const requests = h.asp.log.filter((x) => x.fields.mission_expires_in !== undefined);
    for (const x of requests) expect(x.fields.authorization_details).toBe(f.detail(50000));
    expect(requests.map((x) => [x.path, x.status])).toEqual([
      ['/par', 201],
      ['/par', 201],
    ]);
    expect(without).toEqual({ status: 0, unsent: 'authorization_details' });
    expect([started, remedied, w.phase]).toEqual(['active', { status: 401, remedy: 'mission' }, 'awaiting']);
  } finally {
    await h.close();
    await f.close();
  }
});
it('names the access token type as subject_token_type on every exchange it sends (@spec mission-base#exchange, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  const h = await through(f);
  try {
    const { w, t } = await h.begin();
    const outcomes = [await w.narrow(f.detail(25000)), await w.narrow(f.detail(10000))];
    const exchanges = h.asp.log.filter((x) => x.fields.grant_type === exchange);
    for (const x of exchanges) expect(x.fields.subject_token_type).toBe(access);
    expect(exchanges.map((x) => x.fields.subject_token)).toEqual([t.access_token, t.access_token]);
    expect(outcomes.map((o) => [o.status, o.issued_token_type])).toEqual([
      [200, access],
      [200, access],
    ]);
  } finally {
    await h.close();
    await f.close();
  }
});
it('stops the work on a mission_error from the authorization server, with a known or an unknown value, and requests no further token for it (@spec mission-base#gating, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  const h = await through(f);
  try {
    const declined = [{ status: 0 }, { status: 0 }, { status: 0 }];
    // A known value: the operator ends W1. The resource is not told, so the
    // client learns it at its next refresh, once the token has expired.
    const one = await h.begin();
    expect((await f.end(one.w.mission)).status).toBe(204);
    f.advance(60);
    let mark = h.asp.log.length;
    expect(await one.w.pay(1)).toEqual({ status: 401, remedy: 'refresh' });
    const after = [await one.w.pay(1), await one.w.renew(), await one.w.narrow(f.detail(1))];
    expect(h.asp.log.slice(mark).map((x) => [x.fields.grant_type, x.status])).toEqual([['refresh_token', 400]]);
    expect(after).toEqual(declined);
    expect(one.w.phase).toBe('ended');
    // A value the client does not know, forged while the Mission stays active.
    const two = await h.begin();
    f.advance(60);
    h.asp.control.rewrite = (seen, reply) =>
      seen.fields.grant_type === 'refresh_token'
        ? { ...reply, status: 400, body: JSON.stringify({ error: 'invalid_grant', mission_error: 'example_superseded' }) }
        : undefined;
    mark = h.asp.log.length;
    expect(await two.w.pay(1)).toEqual({ status: 401, remedy: 'refresh' });
    h.asp.control.rewrite = undefined;
    const later = [await two.w.pay(1), await two.w.renew(), await two.w.narrow(f.detail(1))];
    expect(h.asp.log.slice(mark).map((x) => [x.fields.grant_type, x.status])).toEqual([['refresh_token', 400]]);
    expect(later).toEqual(declined);
    expect(two.w.phase).toBe('ended');
    // The client stopped on the error alone: the Mission is active and would refresh.
    expect((await f.get(two.w.mission)).state).toBe('active');
  } finally {
    await h.close();
    await f.close();
  }
});
it('keeps its grant and stops automatic retries on a mission_refusal it does not recognize, retrying automatically only a reason it knows permits it (@spec mission-base#gating, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  const h = await through(f);
  try {
    const sent = (from: number) => h.asp.log.slice(from).map((x) => x.fields.grant_type ?? x.path);
    // A reason the client knows permits a retry: `suspended` can clear.
    const known = await h.begin();
    f.as.control.suspended.add(known.w.mission);
    let mark = h.asp.log.length;
    expect(await known.w.renew()).toEqual({ status: 400, error: 'mission_refused', mission_refusal: 'suspended' });
    expect(sent(mark)).toEqual(['refresh_token', 'refresh_token', 'refresh_token']);
    expect(known.w.phase).toBe('held');
    // The same refusal, rewritten to a reason the client does not recognize.
    const unknown = await h.begin();
    f.as.control.suspended.add(unknown.w.mission);
    h.asp.control.rewrite = (seen, reply) =>
      seen.fields.grant_type === 'refresh_token' && reply.status === 400
        ? json(reply, (b) => ({ ...b, mission_refusal: 'example_paused' }))
        : undefined;
    mark = h.asp.log.length;
    const refused = await unknown.w.renew();
    // Nothing automatic follows. The access token it holds stays usable.
    const later = [await unknown.w.renew(), await unknown.w.narrow(f.detail(1)), await unknown.w.pay(1)];
    expect(sent(mark)).toEqual(['refresh_token']);
    expect(refused).toEqual({ status: 400, error: 'mission_refused', mission_refusal: 'example_paused' });
    expect(later).toEqual([{ status: 0 }, { status: 0 }, { status: 200 }]);
    expect(unknown.w.phase).toBe('held');
    // The grant is kept: once the suspension clears, an explicit retry refreshes.
    h.asp.control.rewrite = undefined;
    f.as.control.suspended.delete(unknown.w.mission);
    expect(await unknown.w.resume()).toMatchObject({ status: 200, mission_id: unknown.w.mission });
    expect(unknown.w.phase).toBe('active');
  } finally {
    await h.close();
    await f.close();
  }
});
it('treats terminated with any reason, including one it does not recognize, as an ended Mission and never resumes the work, while another state only pauses it (@spec mission-base#lifecycle, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  const h = await through(f);
  try {
    // The client reads its Missions' records with its own endpoint token.
    f.as.control.policy.agent = { read: '*' };
    const reader = await f.credential('agent', 'mission:read');
    const shown = (value: Record<string, unknown>) => (seen: Seen, reply: Reply) =>
      seen.method === 'GET' && seen.path.startsWith('/missions/') ? json(reply, (b) => ({ ...b, ...value })) : undefined;
    // A state other than active, recognized or not, permits no reliance until
    // the record shows active again.
    const paused = await h.begin({ reader });
    h.asp.control.rewrite = shown({ state: 'example_paused' });
    expect(await paused.w.check()).toMatchObject({ status: 200, state: 'example_paused' });
    expect(await paused.w.pay(1)).toEqual({ status: 0 });
    expect(h.rsp.log).toEqual([]);
    h.asp.control.rewrite = undefined;
    expect(await paused.w.check()).toMatchObject({ status: 200, state: 'active' });
    expect(await paused.w.pay(1)).toEqual({ status: 200 });
    // terminated with a reason the client does not recognize, forged while the
    // Mission is active at the authorization server.
    const ended = await h.begin({ reader });
    h.asp.control.rewrite = shown({
      state: 'terminated',
      termination: { reason: 'example_completed', terminated_at: new Date(f.now() * 1000).toISOString() },
    });
    expect(await ended.w.check()).toMatchObject({ status: 200, state: 'terminated' });
    h.asp.control.rewrite = undefined;
    const [asMark, rsMark] = [h.asp.log.length, h.rsp.log.length];
    const later = [await ended.w.check(), await ended.w.pay(1), await ended.w.renew(), await ended.w.narrow(f.detail(1))];
    expect(h.rsp.log.slice(rsMark)).toEqual([]);
    expect(h.asp.log.slice(asMark)).toEqual([]);
    expect(later).toEqual([{ status: 0 }, { status: 0 }, { status: 0 }, { status: 0 }]);
    expect(ended.w.phase).toBe('ended');
    expect((await f.get(ended.w.mission)).state).toBe('active');
  } finally {
    await h.close();
    await f.close();
  }
});
it('acts only on the error code for a mission_denial value it does not recognize, and seeks no Mission-bound token for it (@spec mission-base#challenge, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  const h = await through(f);
  try {
    const location = `resource_metadata="${f.rs.url}/.well-known/oauth-protected-resource"`;
    // What the client sends the authorization server after one forged challenge.
    const reaction = async (status: number, params: string) => {
      const { w } = await h.begin();
      h.rsp.control.rewrite = (seen, reply) =>
        seen.path === '/pay'
          ? { ...reply, status, headers: new Headers({ 'www-authenticate': `Bearer ${params}, ${location}` }), body: '' }
          : undefined;
      const mark = h.asp.log.length;
      const outcome = await w.pay(1);
      h.rsp.control.rewrite = undefined;
      return { outcome, sent: h.asp.log.slice(mark).map((x) => x.fields.grant_type ?? x.path) };
    };
    const bare = await reaction(401, 'error="invalid_token"');
    const unknown = await reaction(401, 'error="invalid_token", mission_denial="example_unknown"');
    const scope = await reaction(403, 'error="insufficient_scope"');
    const scopeUnknown = await reaction(403, 'error="insufficient_scope", mission_denial="example_unknown"');
    const required = await reaction(401, 'error="invalid_token", mission_denial="mission_required"');
    // An unrecognized value: exactly what the error code alone gives.
    expect(unknown.sent).toEqual(bare.sent);
    expect(scopeUnknown.sent).toEqual(scope.sent);
    expect([bare.sent, scope.sent]).toEqual([['refresh_token'], []]);
    expect([unknown.outcome, scopeUnknown.outcome]).toEqual([
      { status: 401, remedy: 'refresh' },
      { status: 403, remedy: 'none' },
    ]);
    // Control: `mission_required` sends a new Mission request.
    expect(required.sent).toEqual(['/par']);
  } finally {
    await h.close();
    await f.close();
  }
});
// RFC 9449 for the tests that probe the resource's sender constraint: a proof,
// a token request bound to a key, and a payment under either scheme.
const proof = async (key: CryptoKeyPair, htu: string, iat: number, token?: string) =>
  new SignJWT({ htm: 'POST', htu, iat, jti: randomBytes(16).toString('hex'), ...(token ? { ath: digest(token) } : {}) })
    .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: await exportJWK(key.publicKey) })
    .sign(key.privateKey);
async function bind(f: Awaited<ReturnType<typeof setup>>, key: CryptoKeyPair, fields: Record<string, string>) {
  const res = await fetch(f.meta.token_endpoint, {
    method: 'POST',
    headers: { authorization: basic('agent'), dpop: await proof(key, f.meta.token_endpoint, f.now()) },
    body: new URLSearchParams({ resource: f.rs.url, ...fields }),
  });
  return { status: res.status, ...(await res.json()) };
}
async function present(f: Awaited<ReturnType<typeof setup>>, token: string, scheme: 'Bearer' | 'DPoP', key?: CryptoKeyPair) {
  const res = await fetch(`${f.rs.url}/pay`, {
    method: 'POST',
    headers: {
      authorization: `${scheme} ${token}`,
      'content-type': 'application/json',
      ...(key ? { dpop: await proof(key, `${f.rs.url}/pay`, f.now(), token) } : {}),
    },
    body: JSON.stringify({ amount: 1, currency: 'USD', merchant: 'shop' }),
  });
  return [res.status, res.headers.get('www-authenticate')];
}
it('refuses an ordinary token at the governed operation with invalid_token, mission_denial mission_required and the metadata location, under local validation and introspection (@spec mission-base#rs-enforcement, #2095, D1422, D1424)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, false);
    try {
      // A credential issued before the deployment classified the resource.
      f.as.control.governed = false;
      const ordinary = await f.send({ grant_type: 'client_credentials' });
      f.as.control.governed = true;
      expect(ordinary).toMatchObject({ status: 200, token_type: 'Bearer' });
      if (mode === 'introspect')
        expect(await wire(f.meta.introspection_endpoint, basic('rs'), { token: ordinary.access_token })).toMatchObject({
          status: 200,
          active: true,
          aud: f.rs.url,
        });
      const denied = await f.call(ordinary.access_token, 1);
      expect([denied.status, denied.headers.get('www-authenticate')]).toEqual([
        401,
        `Bearer error="invalid_token", mission_denial="mission_required", resource_metadata="${f.rs.url}/.well-known/oauth-protected-resource"`,
      ]);
      // A Mission-bound token at the same operation is accepted.
      expect((await f.call((await f.start()).access_token, 1)).status).toBe(200);
    } finally {
      await f.close();
    }
  }
});
it('adds mission_denial only for a token it has validated, sender constraint included, and that is addressed to it: a DPoP-bound token presented as Bearer or with another key\'s proof, a token for another audience and an expired token get invalid_token alone (@spec mission-base#challenge, mission-base#rs-enforcement, #2095, D1422, D1424)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, false);
    try {
      const [mine, other] = [await generateKeyPair('ES256'), await generateKeyPair('ES256')];
      const location = `resource_metadata="${f.rs.url}/.well-known/oauth-protected-resource"`;
      const alone = (scheme: string) => [401, `${scheme} error="invalid_token", ${location}`];
      const required = (scheme: string) => [401, `${scheme} error="invalid_token", mission_denial="mission_required", ${location}`];
      // An ordinary token bound to the client's key, issued before the classification.
      f.as.control.governed = false;
      const bound = await bind(f, mine, { grant_type: 'client_credentials' });
      const plain = await f.send({ grant_type: 'client_credentials' });
      f.as.control.governed = true;
      expect([bound.token_type, plain.token_type]).toEqual(['DPoP', 'Bearer']);
      // Validated, addressed here and presented by its holder: the attribute.
      expect(await present(f, bound.access_token, 'DPoP', mine)).toEqual(required('DPoP'));
      expect(await present(f, plain.access_token, 'Bearer')).toEqual(required('Bearer'));
      // The sender constraint fails: as Bearer, with another key's proof, or with no proof.
      expect(await present(f, bound.access_token, 'Bearer')).toEqual(alone('Bearer'));
      expect(await present(f, bound.access_token, 'DPoP', other)).toEqual(alone('DPoP'));
      expect(await present(f, bound.access_token, 'DPoP')).toEqual(alone('DPoP'));
      // Addressed to another resource: an ordinary token the AS issued for it.
      const here = f.as.control.resource;
      Object.assign(f.as.control, { resource: 'https://other.example', governed: false });
      const elsewhere = await f.send({ grant_type: 'client_credentials', resource: 'https://other.example' });
      Object.assign(f.as.control, { resource: here, governed: true });
      expect(decodeJwt(elsewhere.access_token).aud).toBe('https://other.example');
      expect(await present(f, elsewhere.access_token, 'Bearer')).toEqual(alone('Bearer'));
      // A Mission-bound token the client bound to its key at refresh is refused
      // unless its holder presents it.
      const w = await f.start();
      const held = await bind(f, mine, { grant_type: 'refresh_token', refresh_token: w.refresh_token });
      expect(held).toMatchObject({ status: 200, token_type: 'DPoP', mission_id: w.mission_id });
      expect(await present(f, held.access_token, 'Bearer')).toEqual(alone('Bearer'));
      expect(await present(f, held.access_token, 'DPoP', other)).toEqual(alone('DPoP'));
      expect((await present(f, held.access_token, 'DPoP', mine))[0]).toBe(200);
      // Expired: invalid_token alone.
      f.advance(60);
      expect(await present(f, plain.access_token, 'Bearer')).toEqual(alone('Bearer'));
      expect(await present(f, bound.access_token, 'DPoP', mine)).toEqual(alone('DPoP'));
    } finally {
      await f.close();
    }
  }
});
it('stops relying on a Mission as soon as an introspection response reports that it ended, refusing its other tokens while their cached responses are within the age bound (@spec mission-base#window, #2095, D1422, D1424)', async () => {
  const f = await setup('introspect', false, false, false, { cache: 20 });
  try {
    const one = await f.start(),
      two = await f.start();
    // A second token of W1, not yet presented.
    const later = await f.refresh(one.refresh_token);
    for (const t of [one, two]) expect((await f.call(t.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect((await f.end(one.mission_id)).status).toBe(204);
    // A bare inactive response says nothing about the Mission: W1's cached
    // response is still reused within its bound.
    expect((await f.call(later.access_token, 1)).status).toBe(401);
    expect((await f.call(one.access_token, 1)).status).toBe(200);
    // The issuer now discloses the Mission's state in the inactive response.
    f.as.control.disclose = true;
    expect(await wire(f.meta.introspection_endpoint, basic('rs'), { token: later.access_token })).toMatchObject({
      status: 200,
      active: false,
      mission: { issuer: f.as.url, id: one.mission_id, state: 'terminated', termination: { reason: 'revoked' } },
    });
    expect((await f.call(later.access_token, 1)).status).toBe(401);
    // At once, though W1's cached response is 1 second old and its token live.
    expect((await f.call(one.access_token, 1)).status).toBe(401);
    expect((await f.call(two.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('relies on no Mission that an introspection response reports in a state other than active, recognized or not, and relies on it again once a later response reports it active (@spec mission-base#lifecycle, #2095, D1422, D1424)', async () => {
  const f = await setup('introspect', false, false, false, { cache: 20, via: true });
  try {
    for (const state of ['suspended', 'example_paused']) {
      const w = await f.start();
      // A second token of the Mission, not yet presented.
      const other = await f.refresh(w.refresh_token);
      expect((await f.call(w.access_token, 1)).status).toBe(200);
      f.advance(1);
      // The response for the second token reports the Mission in that state.
      f.via!.control.rewrite = (seen, reply) =>
        seen.fields.token === other.access_token
          ? json(reply, (b) => ({ ...b, mission: { ...(b.mission as object), state } }))
          : undefined;
      expect((await f.call(other.access_token, 1)).status).toBe(401);
      // The first token's cached response restores nothing.
      expect((await f.call(w.access_token, 1)).status).toBe(401);
      // A later response that reports it active does.
      f.via!.control.rewrite = undefined;
      f.advance(1);
      expect((await f.call(other.access_token, 1)).status).toBe(200);
      expect((await f.call(w.access_token, 1)).status).toBe(200);
    }
  } finally {
    await f.close();
  }
});
it('refuses a locally validated token before its nbf, on corrected time: with an exact clock until the nbf instant, and with 5 seconds of clock uncertainty until 5 seconds after it (@spec mission-base#window, RFC 7519 Section 4.1.5, D1441)', async () => {
  for (const uncertainty of [0, 5]) {
    const f = await setup('local', false, false, false, { uncertainty });
    try {
      // A 300-second token, valid from 60 seconds after issuance.
      f.as.control.ttl = 300;
      f.as.control.notBefore = 60;
      const w = await f.start(900);
      const claims = decodeJwt(w.access_token);
      expect(claims.nbf).toBe(claims.iat! + 60);
      expect((await f.call(w.access_token, 1)).status).toBe(401);
      f.advance(60 + uncertainty - 1);
      expect(f.now()).toBe(claims.nbf! + uncertainty - 1);
      expect((await f.call(w.access_token, 1)).status).toBe(401);
      f.advance(1);
      expect((await f.call(w.access_token, 1)).status).toBe(200);
    } finally {
      await f.close();
    }
  }
});
it('refuses at the earlier of the Mission\'s expires_at and the end of the acceptance window, measured on a faked clock, under local validation and a cached introspection response (@spec mission-base#window, #2095, D1422, D1424)', async () => {
  // 300-second tokens, which the window leaves no room to outlive.
  const f = await setup('local', false, false, false);
  try {
    f.as.control.ttl = 300;
    // The window ends first: the token is minted at the instant the Mission ends.
    const w = await f.start(900);
    const ending = f.now();
    expect((await f.end(w.mission_id)).status).toBe(204);
    f.advance(299);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect(f.now()).toBe(ending + 300);
    expect((await f.call(w.access_token, 1)).status).toBe(401);
  } finally {
    await f.close();
  }
  // expires_at comes first: a 30-second Mission and 300-second tokens.
  for (const mode of ['local', 'introspect'] as const) {
    const g = await setup(mode, false, false, false, mode === 'introspect' ? { cache: 300 } : {});
    try {
      g.as.control.ttl = 300;
      const short = await g.start(30);
      const until = Date.parse(short.mission_expires_at) / 1000;
      expect(until).toBe(g.now() + 30);
      expect((await g.call(short.access_token, 1)).status).toBe(200);
      // Under introspection only the cached observation answers from here.
      g.as.control.online = false;
      g.advance(29);
      expect((await g.call(short.access_token, 1)).status).toBe(200);
      g.advance(1);
      expect(g.now()).toBe(until);
      expect((await g.call(short.access_token, 1)).status).toBe(401);
    } finally {
      await g.close();
    }
  }
});
it('refuses an operation when it cannot establish the Mission\'s state: introspection unavailable or unreachable with no usable cached observation, or a response whose age it cannot bound (@spec mission-base#window, #2095, D1422, D1424)', async () => {
  const f = await setup('introspect', false, false, false, { cache: 20, via: true });
  try {
    const w = await f.start();
    // Unavailable, with nothing cached.
    f.as.control.online = false;
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    f.as.control.online = true;
    // An age the resource cannot bound: Age malformed, negative or fractional.
    for (const age of ['soon', '-5', '1.5']) {
      f.via!.control.rewrite = (_, reply) => {
        const headers = new Headers(reply.headers);
        headers.set('age', age);
        return { ...reply, headers };
      };
      expect((await f.call(w.access_token, 1)).status).toBe(401);
    }
    f.via!.control.rewrite = undefined;
    // A usable observation, then an outage that outlasts its bound.
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    f.as.control.online = false;
    f.advance(19);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    f.advance(1);
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    // Unreachable: nothing answers at the introspection endpoint.
    f.as.control.online = true;
    const v = await f.start();
    await f.via!.close();
    expect((await f.call(v.access_token, 1)).status).toBe(401);
  } finally {
    await f.close();
  }
});
it('bounds by the window the age of an introspection response that an intermediate cache serves, even when it keeps no cache of its own (@spec mission-base#window, #2095, D1422, D1424)', async () => {
  // A 120-second window, 300-second tokens, and no cache at the resource.
  const f = await setup('introspect', false, false, false, { relay: true, window: 120 });
  try {
    f.as.control.ttl = 300;
    const w = await f.start();
    expect(await f.prime(w.access_token)).toMatchObject({ status: 200, active: true });
    f.relay.hold = true;
    f.advance(119);
    expect((await f.call(w.access_token, 1)).status).toBe(200);
    // Age 120, while the token's exp is 180 seconds away.
    f.advance(1);
    expect((await f.call(w.access_token, 1)).status).toBe(401);
    f.relay.hold = false;
    expect((await f.call(w.access_token, 1)).status).toBe(200);
  } finally {
    await f.close();
  }
});
it('verifies the signature of an ended Mission\'s access token as history and names the Mission from mission.id, yet reports the Mission ended and never active, deciding current state only by a separate Mission Record query (@spec mission-base#decision, #2095, D1422, D1424)', async () => {
  const f = await setup('local', false);
  try {
    const records = f.meta.mission_record_endpoint;
    const audit = auditor({ issuer: f.as.url, jwks: f.as.jwks, records, authorization: f.reader });
    for (const alg of ['EdDSA', 'RS256'] as const) {
      f.as.control.alg = alg;
      const w1 = await f.start(),
        w2 = await f.start();
      expect(decodeProtectedHeader(w1.access_token).alg).toBe(alg);
      expect(await audit(w1.access_token)).toEqual({ verified: true, mission: w1.mission_id, state: 'active', active: true });
      expect((await f.end(w1.mission_id)).status).toBe(204);
      // W1's token is still within its lifetime, and its signature still verifies.
      expect(f.now()).toBeLessThan(decodeJwt(w1.access_token).exp!);
      expect(await audit(w1.access_token)).toEqual({ verified: true, mission: w1.mission_id, state: 'terminated', active: false });
      expect(await audit(w2.access_token)).toEqual({ verified: true, mission: w2.mission_id, state: 'active', active: true });
      // After the token's expiry the history still verifies, and W1 is still ended.
      f.advance(61);
      expect(f.now()).toBeGreaterThan(decodeJwt(w1.access_token).exp!);
      expect(await audit(w1.access_token)).toEqual({ verified: true, mission: w1.mission_id, state: 'terminated', active: false });
      // The audit reopened nothing.
      expect(await f.get(w1.mission_id)).toMatchObject({ status: 200, state: 'terminated' });
      // A token altered to name another Mission does not verify.
      const [header, , signature] = w1.access_token.split('.');
      const claims = { ...decodeJwt(w1.access_token), mission: { issuer: f.as.url, id: w2.mission_id } };
      const altered = `${header}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.${signature}`;
      expect(await audit(altered)).toEqual({ verified: false, active: false });
      // When the record query does not answer, the state is unknown, never active.
      const blind = auditor({ issuer: f.as.url, jwks: f.as.jwks, records, authorization: 'Bearer unrecognized' });
      expect(await audit(w2.access_token)).toMatchObject({ state: 'active', active: true });
      expect(await blind(w2.access_token)).toEqual({ verified: true, mission: w2.mission_id, state: 'unknown', active: false });
    }
  } finally {
    await f.close();
  }
});
it('keeps an existing Mission on the canonical merchant it approved after the alias mapping changes: the resource refuses the replacement merchant, a refreshed token and the record carry the approved one, and an exchange naming the replacement is refused (@spec mission-base#approval, #2095, D1422, D1426)', async () => {
  for (const mode of ['local', 'introspect'] as const) {
    const f = await setup(mode, true, false, false, { merchants: ['shop', 'other'] });
    try {
      const entries = (merchant: string) => JSON.parse(f.detail(50000, { merchant }));
      const carried = async (token: string) =>
        (mode === 'local' ? decodeJwt(token) : await wire(f.meta.introspection_endpoint, basic('rs'), { token }))
          .authorization_details;
      // The client submits the alias; the manager approves what it resolves to.
      const approve = async () => {
        const verifier = randomBytes(32).toString('base64url');
        const par = await f.par({ code_challenge: digest(verifier), authorization_details: f.detail(50000, { merchant: 'Example Shop' }) });
        expect(par).toMatchObject({ status: 201 });
        const shown = await f.open(par.request_uri, 'manager');
        const approved = await f.decide(shown.interaction, 'manager');
        const t = await f.send({ grant_type: 'authorization_code', code: approved.code, code_verifier: verifier });
        expect(t).toMatchObject({ status: 200, mission_id: approved.id });
        return t;
      };
      f.as.control.aliases = { 'Example Shop': 'shop' };
      const t = await approve();
      expect(t.authorization_details).toEqual(entries('shop'));
      expect((await f.call(t.access_token, 100, t.work_id)).status).toBe(200);
      // The deployment now maps the alias to another merchant the type admits.
      f.as.control.aliases = { 'Example Shop': 'other' };
      // The resource refuses a payment to the replacement merchant.
      expect((await f.call(t.access_token, 100, t.work_id, { merchant: 'other' })).status).toBe(403);
      // A refreshed token carries the approved merchant, and the resource
      // refuses the replacement under it too.
      const r = await f.refresh(t.refresh_token);
      expect(r).toMatchObject({ status: 200, mission_id: t.mission_id, authorization_details: entries('shop') });
      expect(await carried(r.access_token)).toEqual(entries('shop'));
      expect((await f.call(r.access_token, 100, t.work_id, { merchant: 'other' })).status).toBe(403);
      expect((await f.call(r.access_token, 100, t.work_id)).status).toBe(200);
      // An exchange naming the replacement merchant, or the alias, is refused;
      // one within the approved entry is not.
      expect(await f.narrow(r.access_token, 100, { merchant: 'other' })).toMatchObject({
        status: 400,
        error: 'invalid_authorization_details',
      });
      expect(await f.narrow(r.access_token, 100, { merchant: 'Example Shop' })).toMatchObject({
        status: 400,
        error: 'invalid_authorization_details',
      });
      const n = await f.narrow(r.access_token, 100);
      expect(n).toMatchObject({ status: 200, authorization_details: JSON.parse(f.detail(100)) });
      // The record keeps the approved canonical entry and what was submitted.
      expect(await f.get(t.mission_id)).toMatchObject({
        status: 200,
        authority_set: entries('shop'),
        decision: { submitted: entries('Example Shop')[0] },
      });
      // The new mapping governs a new approval only.
      const u = await approve();
      expect(u.authorization_details).toEqual(entries('other'));
      expect((await f.call(u.access_token, 100, u.work_id, { merchant: 'other' })).status).toBe(200);
      expect((await f.call(u.access_token, 100, u.work_id)).status).toBe(403);
    } finally {
      await f.close();
    }
  }
});
