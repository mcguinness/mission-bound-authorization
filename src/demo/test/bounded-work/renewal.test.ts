import { createHash, randomBytes } from 'node:crypto';
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { expect, it } from 'vitest';
import { authority } from './authority.js';
import { payments } from './resource.js';

// Renewal forms `grant` and `none`, the fixture's workload renewal grant and
// the ending authorization. Each party reads one test clock fixed at T0.
const digest = (text: string) => createHash('sha256').update(text).digest('base64url');
const basic = (who: string, secret = 'test') =>
  `Basic ${Buffer.from(`${who}:${secret}`).toString('base64')}`;
const hex = () => randomBytes(16).toString('hex');
const access = 'urn:ietf:params:oauth:token-type:access_token';
const exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
const jwtBearer = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const WIP = 'https://wip.example';
const T0 = Date.parse('2026-01-15T09:00:00Z') / 1000;
// The uniform refusal of a renewal grant: no Mission member.
const bare = { status: 400, error: 'invalid_grant' };
// Every response body the test client reads, in order.
const seen: Record<string, unknown>[] = [];
async function wire(
  url: string,
  authorization: string | undefined,
  fields?: Record<string, string>,
  method = fields ? 'POST' : 'GET',
  headers: Record<string, string> = {},
) {
  const res = await fetch(url, {
    method,
    headers: { ...headers, ...(authorization ? { authorization } : {}) },
    ...(fields ? { body: new URLSearchParams(fields) } : {}),
  });
  const text = await res.text();
  const body = { status: res.status, ...(text ? JSON.parse(text) : {}) };
  seen.push(body);
  return body;
}
async function setup(external = false) {
  let now = T0;
  const wip = await generateKeyPair('ES256');
  const origin = await generateKeyPair('ES256');
  const holder = await generateKeyPair('ES256');
  const thumbprint = await calculateJwkThumbprint(await exportJWK(holder.publicKey));
  const trust = {
    issuer: 'https://origin.example',
    key: origin.publicKey,
    holder: holder.publicKey,
    thumbprint,
    withdrawn: new Set<string>(),
  };
  // Decision C: the issuer-qualified agent identifier maps to a Mission client.
  const principals = [
    { iss: WIP, sub: 'agent-1', client: 'worker' },
    { iss: WIP, sub: 'agent-2', client: 'peer' },
    { iss: WIP, sub: 'agent-0', client: 'agent' },
  ];
  const as = await authority(() => now, false, false, external ? trust : undefined, {
    issuer: WIP,
    key: wip.publicKey,
    principals,
  });
  const rs = await payments(as.url, as.publicKey, () => now, 'local', false);
  as.control.resource = rs.url;
  const meta = await fetch(`${as.url}/.well-known/oauth-authorization-server`).then((r) => r.json());
  const detail = (max_minor: number) =>
    JSON.stringify([
      {
        type: 'https://pay.example/types/fixed',
        actions: ['pay'],
        locations: [rs.url],
        currency: 'USD',
        merchant: 'shop',
        max_minor,
      },
    ]);
  const token = (
    authorization: string | undefined,
    fields: Record<string, string>,
    headers?: Record<string, string>,
  ) => wire(meta.token_endpoint, authorization, { resource: rs.url, ...fields }, 'POST', headers);
  const open = async (request_uri: string, user: string) => {
    const shown = await wire(
      `${meta.authorization_endpoint}?${new URLSearchParams({ request_uri })}`,
      basic(user),
    );
    return wire(meta.authorization_endpoint, basic(user), {
      interaction: shown.interaction,
      decision: 'approve',
    });
  };
  // The external case: a signed attested instruction inside a Request Object.
  async function signedPar(challenge: string, lifetime: number, limit: number) {
    const instance = hex();
    const input = await new SignJWT({
      client_id: 'agent',
      cnf: { jkt: thumbprint },
      intent: { intent_id: hex(), approval_context: 'attested_instruction' },
      authorization_details: JSON.parse(detail(75000)),
    })
      .setIssuer(trust.issuer)
      .setSubject('alice')
      .setAudience(as.url)
      .setJti(instance)
      .setIssuedAt(now)
      .setExpirationTime(now + 900)
      .setProtectedHeader({ alg: 'ES256', typ: 'intent+jwt' })
      .sign(origin.privateKey);
    const request = await new SignJWT({
      client_id: 'agent',
      response_type: 'code',
      code_challenge_method: 'S256',
      code_challenge: challenge,
      resource: rs.url,
      mission_expires_in: lifetime,
      authorization_details: JSON.parse(detail(limit)),
      intent_token: input,
    })
      .setIssuer('agent')
      .setAudience(as.url)
      .setJti(hex())
      .setIssuedAt(now)
      .setExpirationTime(now + 60)
      .setProtectedHeader({ alg: 'ES256', typ: 'oauth-authz-req+jwt' })
      .sign(holder.privateKey);
    const par = await wire(meta.pushed_authorization_request_endpoint, basic('agent'), {
      client_id: 'agent',
      request,
    });
    return { request_uri: par.request_uri as string, instance, input: digest(input) };
  }
  type Options = { lifetime?: number; limit?: number; user?: string };
  // PAR by the client and the user's approval: the approving user is the
  // Mission's resource owner. The Mission exists from here. In the external
  // case agent's registration requires the signed input.
  async function request(client: string, { lifetime = 600, limit = 50000, user = 'alice' }: Options = {}) {
    const verifier = randomBytes(32).toString('base64url');
    const signed = external && client === 'agent' ? await signedPar(digest(verifier), lifetime, limit) : undefined;
    const par =
      signed ??
      (await wire(meta.pushed_authorization_request_endpoint, basic(client), {
        response_type: 'code',
        client_id: client,
        resource: rs.url,
        code_challenge_method: 'S256',
        code_challenge: digest(verifier),
        mission_expires_in: String(lifetime),
        authorization_details: detail(limit),
      }));
    return { approved: await open(par.request_uri, user), verifier, instance: signed?.instance, input: signed?.input };
  }
  async function approve(client: string, options?: Options) {
    const { approved, verifier, instance, input } = await request(client, options);
    expect(approved).toMatchObject({ status: 200, id: expect.any(String), code: expect.any(String) });
    const redeem = () =>
      token(basic(client), {
        grant_type: 'authorization_code',
        code: approved.code,
        code_verifier: verifier,
      });
    return { id: approved.id as string, instance, input, approved, redeem };
  }
  async function create(client: string, options?: Options) {
    const { id, redeem } = await approve(client, options);
    const t = await redeem();
    expect(t).toMatchObject({ status: 200, mission_id: id });
    return t;
  }
  // A renewal assertion from the test Workload Identity Provider.
  const assertion = (
    sub: string,
    id: string,
    claims: Record<string, unknown> = {},
    typ = 'example-workload-grant+jwt',
    key = wip.privateKey,
  ) =>
    new SignJWT({
      iss: WIP,
      sub,
      aud: as.url,
      iat: now,
      exp: now + 60,
      jti: hex(),
      mission: { id, issuer: as.url },
      ...claims,
    })
      .setProtectedHeader({ alg: 'ES256', typ })
      .sign(key);
  // Presented with no client authentication (RFC 7523), with a DPoP proof when given.
  const renew = (jwt: string, extra: Record<string, string> = {}, dpop?: string) =>
    token(undefined, { grant_type: jwtBearer, assertion: jwt, ...extra }, dpop ? { dpop } : {});
  // A DPoP proof for the token endpoint (RFC 9449 Section 4.2).
  const proof = async (key: CryptoKeyPair, htu = meta.token_endpoint) =>
    new SignJWT({ htm: 'POST', htu, iat: now, jti: hex() })
      .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: await exportJWK(key.publicKey) })
      .sign(key.privateKey);
  const path = (id: string) => `${meta.mission_record_endpoint}/${id}`;
  // The Mission Record endpoint request for a scope by client credentials.
  const ask = (who: string, scope: string, secret?: string) =>
    wire(meta.token_endpoint, basic(who, secret), {
      grant_type: 'client_credentials',
      resource: meta.mission_record_endpoint,
      scope,
    });
  const credential = async (who: string, scope: string, secret?: string) => {
    const t = await ask(who, scope, secret);
    expect(t).toMatchObject({ status: 200, scope });
    return `Bearer ${t.access_token}`;
  };
  // A pushed request for an endpoint token carrying mission:end for a user.
  const push = (client: string, challenge: string, secret?: string) =>
    wire(meta.pushed_authorization_request_endpoint, basic(client, secret), {
      response_type: 'code',
      client_id: client,
      resource: meta.mission_record_endpoint,
      scope: 'mission:end',
      code_challenge_method: 'S256',
      code_challenge: challenge,
    });
  // An endpoint token issued to the client for the user who authorizes it.
  async function delegated(client: string, user: string, secret?: string) {
    const verifier = randomBytes(32).toString('base64url');
    const par = await push(client, digest(verifier), secret);
    const { code } = await open(par.request_uri, user);
    const t = await wire(meta.token_endpoint, basic(client, secret), {
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      resource: meta.mission_record_endpoint,
    });
    expect(t).toMatchObject({ status: 200, scope: 'mission:end' });
    return `Bearer ${t.access_token}`;
  }
  const reader = await credential('record-reader', 'mission:read');
  return {
    as,
    trust,
    wip,
    detail,
    token,
    request,
    approve,
    create,
    assertion,
    renew,
    proof,
    ask,
    push,
    credential,
    delegated,
    introspect: (jwt: string) => wire(meta.introspection_endpoint, basic('rs'), { token: jwt }),
    now: () => now,
    advance: (n: number) => {
      now += n;
    },
    get: (id: string) => wire(path(id), reader),
    end: (id: string, authorization: string) => wire(path(id), authorization, undefined, 'DELETE'),
    pay: (jwt: string, amount: number) =>
      fetch(`${rs.url}/pay`, {
        method: 'POST',
        headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
        body: JSON.stringify({ amount, currency: 'USD', merchant: 'shop' }),
      }),
    close: async () => {
      await rs.close();
      await as.close();
    },
  };
}

it('a none Mission narrows by exchange to no later than its subject token and gets no refresh token (@spec mission-base#lineage, #2095, D1409)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'none';
    const first = await f.create('worker');
    expect(first).not.toHaveProperty('refresh_token');
    f.advance(30);
    const t = await f.token(basic('worker'), {
      grant_type: exchange,
      subject_token_type: access,
      subject_token: first.access_token,
      authorization_details: f.detail(25000),
    });
    expect(t).toMatchObject({ status: 200, mission_id: first.mission_id, issued_token_type: access });
    expect(t).not.toHaveProperty('refresh_token');
    const [issued, subject] = [decodeJwt(t.access_token), decodeJwt(first.access_token)];
    expect(issued.mission).toEqual({ id: first.mission_id, issuer: f.as.url });
    expect(issued.exp).toBeLessThanOrEqual(subject.exp ?? 0);
  } finally {
    await f.close();
  }
});

it('a none Mission refuses a refresh and a renewal assertion and issues no token (@spec mission-base#lineage, #2095, D1409)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'none';
    const first = await f.create('worker');
    expect(first).not.toHaveProperty('refresh_token');
    expect(
      await f.token(basic('worker'), { grant_type: 'refresh_token', refresh_token: first.access_token }),
    ).toEqual(bare);
    expect(await f.renew(await f.assertion('agent-1', first.mission_id))).toEqual(bare);
    expect((await f.get(first.mission_id)).state).toBe('active');
  } finally {
    await f.close();
  }
});

it('a grant Mission renews under the same Mission on a fresh assertion with no refresh token (@spec mission-base#lineage, #2095, D1409)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const first = await f.create('worker');
    expect(first).not.toHaveProperty('refresh_token');
    f.advance(50);
    const t = await f.renew(await f.assertion('agent-1', first.mission_id));
    expect(t).toMatchObject({
      status: 200,
      token_type: 'Bearer',
      mission_id: first.mission_id,
      mission_expires_at: first.mission_expires_at,
      authorization_details: first.authorization_details,
    });
    expect(t).not.toHaveProperty('refresh_token');
    expect(decodeJwt(t.access_token)).toMatchObject({
      mission: { id: first.mission_id, issuer: f.as.url },
      client_id: 'worker',
      sub: 'alice',
      exp: f.now() + 60,
    });
    expect((await f.pay(t.access_token, 100)).status).toBe(200);
    // The form, renewal authorization and ending authorization stay out of the record.
    const ordinary = await f.create('agent');
    expect(Object.keys(await f.get(first.mission_id)).sort()).toEqual(
      Object.keys(await f.get(ordinary.mission_id)).sort(),
    );
  } finally {
    await f.close();
  }
});


it('a replayed renewal assertion is refused and two concurrent presentations yield one token (@spec mission-base#gating, #2095, D1409, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const { mission_id } = await f.create('worker');
    const jwt = await f.assertion('agent-1', mission_id);
    const both = await Promise.all([f.renew(jwt), f.renew(jwt)]);
    expect(both.filter((r) => r.status === 200)).toHaveLength(1);
    expect(both.find((r) => r.status !== 200)).toEqual(bare);
    expect(await f.renew(jwt)).toEqual(bare);
    const last = await f.assertion('agent-1', mission_id);
    expect(await f.renew(last)).toMatchObject({ status: 200, mission_id });
    // After the resource owner's token ends the Mission, a replay still gets no Mission member.
    expect(await f.end(mission_id, await f.delegated('worker', 'alice'))).toEqual({ status: 204 });
    expect(await f.renew(last)).toEqual(bare);
    expect(await f.renew(await f.assertion('agent-1', mission_id))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
  } finally {
    await f.close();
  }
});

it('an assertion naming another principal\'s Mission gets the same bare invalid_grant as an unknown Mission (@spec mission-base#lineage, #2095, D1409, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    f.as.control.forms.peer = 'grant';
    const mine = await f.create('worker');
    const theirs = await f.create('peer');
    const unauthorized = await f.renew(await f.assertion('agent-1', theirs.mission_id));
    const unknown = await f.renew(await f.assertion('agent-1', 'no-such-mission'));
    expect(unauthorized).toEqual(bare);
    expect(unknown).toEqual(unauthorized);
    // Invalid assertions get the same refusal.
    const stranger = await generateKeyPair('ES256');
    const id = mine.mission_id;
    for (const jwt of [
      await f.assertion('agent-9', id),
      await f.assertion('agent-1', id, { iss: 'https://other-wip.example' }),
      await f.assertion('agent-1', id, { aud: 'https://other-as.example' }),
      await f.assertion('agent-1', id, {}, 'oauth-wag+jwt'),
      await f.assertion('agent-1', id, {}, undefined, stranger.privateKey),
      await f.assertion('agent-1', id, { exp: f.now() + 120 }),
      await f.assertion('agent-1', id, { iat: f.now() + 5, exp: f.now() + 30 }),
      await f.assertion('agent-1', id, { mission: { id, issuer: 'https://other-as.example' } }),
    ])
      expect(await f.renew(jwt)).toEqual(bare);
    expect(await f.renew(await f.assertion('agent-2', theirs.mission_id))).toMatchObject({
      status: 200,
      mission_id: theirs.mission_id,
    });
    expect(await f.renew(await f.assertion('agent-1', id))).toMatchObject({ status: 200, mission_id: id });
    // Ended by its resource owner, another principal's Mission still looks unknown.
    expect(await f.end(theirs.mission_id, await f.delegated('peer', 'alice'))).toEqual({ status: 204 });
    expect(await f.renew(await f.assertion('agent-1', theirs.mission_id))).toEqual(unknown);
  } finally {
    await f.close();
  }
});

it('ending one of a principal\'s two Missions leaves the other renewable (@spec mission-base#lineage, #2095, D1409, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const one = await f.create('worker');
    const two = await f.create('worker');
    const forAlice = await f.delegated('worker', 'alice');
    expect(await f.end(one.mission_id, forAlice)).toEqual({ status: 204 });
    expect(await f.renew(await f.assertion('agent-1', one.mission_id))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
    expect(await f.renew(await f.assertion('agent-1', two.mission_id))).toMatchObject({
      status: 200,
      mission_id: two.mission_id,
    });
    expect((await f.get(two.mission_id)).state).toBe('active');
    expect(await f.end(two.mission_id, forAlice)).toEqual({ status: 204 });
    expect((await f.get(two.mission_id)).state).toBe('terminated');
  } finally {
    await f.close();
  }
});

it('a renewal after termination or withdrawal gets invalid_grant with mission_error (@spec mission-base#gating, #2095, D1409, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const { mission_id } = await f.create('worker');
    expect(await f.end(mission_id, basic('operator'))).toEqual({ status: 204 });
    expect(await f.renew(await f.assertion('agent-1', mission_id))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
  } finally {
    await f.close();
  }
  // Withdrawal of the signed external input, checked at the renewal.
  const g = await setup(true);
  try {
    g.as.control.forms.agent = 'grant';
    // The ending authorization is bound to Alice, so agent must already be
    // registered for an endpoint token carrying mission:end, or the Mission
    // would be `refresh`.
    g.as.control.scopes.agent = ['mission:read', 'mission:end'];
    const { id, instance, redeem } = await g.approve('agent');
    const first = await redeem();
    expect(first).toMatchObject({ status: 200, mission_id: id });
    expect(first).not.toHaveProperty('refresh_token');
    expect(await g.renew(await g.assertion('agent-0', id))).toMatchObject({ status: 200 });
    g.trust.withdrawn.add(instance ?? '');
    expect(await g.renew(await g.assertion('agent-0', id))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
    expect((await g.get(id)).termination).toMatchObject({ reason: 'revoked', cause: 'withdrawn' });
  } finally {
    await g.close();
  }
});

it('a renewal asking for more than the Approved Authority is refused (@spec mission-base#gating, #2095, D1409)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const { mission_id } = await f.create('worker');
    const broader = await f.renew(await f.assertion('agent-1', mission_id), {
      authorization_details: f.detail(50001),
    });
    expect(broader).toEqual({ status: 400, error: 'invalid_authorization_details' });
    const narrower = await f.renew(await f.assertion('agent-1', mission_id), {
      authorization_details: f.detail(20000),
    });
    expect(narrower).toMatchObject({ status: 200, authorization_details: JSON.parse(f.detail(20000)) });
    // A later renewal draws on the Approved Authority, not on the last token.
    expect(await f.renew(await f.assertion('agent-1', mission_id))).toMatchObject({
      status: 200,
      authorization_details: JSON.parse(f.detail(50000)),
    });
  } finally {
    await f.close();
  }
});

it('another client gets 404 and the Mission stays active, even with a token for the Mission\'s resource owner (@spec mission-base#lifecycle, #2095, D1409, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const { mission_id } = await f.create('worker');
    const unknown = await f.end('no-such-mission', basic('peer'));
    expect(unknown).toEqual({ status: 404 });
    for (const credential of [
      basic('peer'),
      basic('agent'),
      await f.credential('peer', 'mission:end'),
      await f.delegated('peer', 'alice'),
    ])
      expect(await f.end(mission_id, credential)).toEqual(unknown);
    expect((await f.get(mission_id)).state).toBe('active');
  } finally {
    await f.close();
  }
});

it('a later configuration change keeps each Mission\'s form and ending authorization (@spec mission-base#lineage, #2095, D1409, D1411)', async () => {
  const f = await setup();
  try {
    const refresh = await f.create('worker');
    expect(refresh.refresh_token).toEqual(expect.any(String));
    const kept = await f.approve('worker');
    f.as.control.forms.worker = 'none';
    expect((await kept.redeem()).refresh_token).toEqual(expect.any(String));
    const none = await f.approve('worker');
    f.as.control.forms.worker = 'grant';
    const grant = await f.create('worker');
    f.as.control.forms.worker = 'refresh';
    const late = await none.redeem();
    expect(late).toMatchObject({ status: 200, mission_id: none.id });
    expect(late).not.toHaveProperty('refresh_token');
    const renewed = await f.renew(await f.assertion('agent-1', grant.mission_id));
    expect(renewed).toMatchObject({ status: 200, mission_id: grant.mission_id });
    expect(renewed).not.toHaveProperty('refresh_token');
    f.as.control.forms.worker = 'grant';
    expect(await f.token(basic('worker'), { grant_type: 'refresh_token', refresh_token: refresh.refresh_token })).toMatchObject({
      status: 200,
      mission_id: refresh.mission_id,
    });
    // The refresh Mission has no ending authorization, whatever the client's form now.
    const forAlice = await f.delegated('worker', 'alice');
    expect(await f.end(refresh.mission_id, forAlice)).toEqual({ status: 404 });
    expect((await f.get(refresh.mission_id)).state).toBe('active');
    f.as.control.forms.worker = 'refresh';
    expect(await f.end(none.id, forAlice)).toEqual({ status: 204 });
    expect(await f.end(grant.mission_id, forAlice)).toEqual({ status: 204 });
  } finally {
    await f.close();
  }
});

it('an expired assertion gets no mission_error while a valid one under the same ended Mission does (@spec mission-base#gating, #2095, D1409, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const short = await f.create('worker', { lifetime: 120 });
    const revoked = await f.create('worker');
    const early = [
      await f.assertion('agent-1', short.mission_id),
      await f.assertion('agent-1', revoked.mission_id),
    ];
    expect(await f.end(revoked.mission_id, await f.delegated('worker', 'alice'))).toEqual({
      status: 204,
    });
    // Past both assertions' exp and the short Mission's expires_at.
    f.advance(130);
    for (const jwt of early) expect(await f.renew(jwt)).toEqual(bare);
    expect(await f.renew(await f.assertion('agent-1', short.mission_id))).toEqual({
      ...bare,
      mission_error: 'expired',
    });
    expect(await f.renew(await f.assertion('agent-1', revoked.mission_id))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
  } finally {
    await f.close();
  }
});

it('two resource owners sharing one confidential client each end only their own Mission, and the client\'s own credentials end neither without the client-wide policy and both with it (@spec mission-base#lifecycle, #management, #2095, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.kiosk = 'none';
    const alice = await f.create('kiosk');
    const bob = await f.create('kiosk', { user: 'bob' });
    expect([(await f.get(alice.mission_id)).sub, (await f.get(bob.mission_id)).sub]).toEqual(['alice', 'bob']);
    const forAlice = await f.delegated('kiosk', 'alice');
    const forBob = await f.delegated('kiosk', 'bob');
    const ownToken = await f.credential('kiosk', 'mission:end');
    const own = [basic('kiosk'), ownToken];
    // Authenticating as the confidential client establishes no authority over
    // the Missions of the users it serves.
    for (const credential of own)
      for (const id of [alice.mission_id, bob.mission_id])
        expect(await f.end(id, credential)).toEqual({ status: 404 });
    expect(await f.end(bob.mission_id, forAlice)).toEqual({ status: 404 });
    expect(await f.end(alice.mission_id, forBob)).toEqual({ status: 404 });
    expect((await f.get(alice.mission_id)).state).toBe('active');
    expect((await f.get(bob.mission_id)).state).toBe('active');
    expect(await f.end(alice.mission_id, forAlice)).toEqual({ status: 204 });
    expect((await f.get(bob.mission_id)).state).toBe('active');
    expect(await f.end(bob.mission_id, forBob)).toEqual({ status: 204 });
    // The explicit policy that kiosk alone holds its credentials and may end
    // every user's Missions, in force when these two are created.
    f.as.control.clientWide.add('kiosk');
    const alice2 = await f.create('kiosk');
    const bob2 = await f.create('kiosk', { user: 'bob' });
    // A token for one user still ends nothing of another user's.
    expect(await f.end(bob2.mission_id, forAlice)).toEqual({ status: 404 });
    expect(await f.end(alice2.mission_id, ownToken)).toEqual({ status: 204 });
    expect(await f.end(bob2.mission_id, ownToken)).toEqual({ status: 204 });
    expect((await f.get(alice2.mission_id)).termination).toMatchObject({ reason: 'revoked' });
    expect((await f.get(bob2.mission_id)).termination).toMatchObject({ reason: 'revoked' });
  } finally {
    await f.close();
  }
});

it('adding the client-wide policy later does not widen a resource-owner-bound ending authorization, and withdrawing it stops the client\'s own credentials while the resource owner\'s token still ends the Mission (@spec mission-base#lifecycle, #management, #2095, D1411, D1413)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.kiosk = 'none';
    const before = await f.create('kiosk');
    f.as.control.clientWide.add('kiosk');
    const ended = await f.create('kiosk');
    const kept = await f.create('kiosk');
    const own = [basic('kiosk'), await f.credential('kiosk', 'mission:end')];
    // While the policy holds, it does not reach a Mission created without it.
    for (const credential of own)
      expect(await f.end(before.mission_id, credential)).toEqual({ status: 404 });
    expect((await f.get(before.mission_id)).state).toBe('active');
    expect(await f.end(ended.mission_id, basic('kiosk'))).toEqual({ status: 204 });
    // Withdrawn, it no longer lets the client's own credentials end anything.
    f.as.control.clientWide.delete('kiosk');
    for (const credential of own)
      expect(await f.end(kept.mission_id, credential)).toEqual({ status: 404 });
    expect((await f.get(kept.mission_id)).state).toBe('active');
    // The resource-owner-bound authorization survives, for both Missions.
    const forAlice = await f.delegated('kiosk', 'alice');
    expect(await f.end(kept.mission_id, forAlice)).toEqual({ status: 204 });
    expect(await f.end(before.mission_id, forAlice)).toEqual({ status: 204 });
  } finally {
    await f.close();
  }
});

it('a refresh Mission\'s client ends it with its own credentials only while the client-wide policy holds, even where the Mission Record policy grants it the ending (@spec mission-base#management, #2095, D1413)', async () => {
  const f = await setup();
  try {
    const refresh = await f.create('worker');
    expect(refresh.refresh_token).toEqual(expect.any(String));
    const id = refresh.mission_id;
    // The Mission Record policy explicitly grants worker the ending of this Mission.
    f.as.control.policy.worker = { end: [id] };
    const own = [basic('worker'), await f.credential('worker', 'mission:end')];
    for (const credential of own) expect(await f.end(id, credential)).toEqual({ status: 404 });
    expect((await f.get(id)).state).toBe('active');
    f.as.control.clientWide.add('worker');
    expect(await f.end(id, basic('worker'))).toEqual({ status: 204 });
    expect((await f.get(id)).termination).toMatchObject({ reason: 'revoked' });
  } finally {
    await f.close();
  }
});

it('a client that cannot already end a Mission at the endpoint gets refresh, or no Mission without refresh tokens, and creating a Mission authorizes no mechanism (@spec mission-base#lifecycle, #lineage, #2095, D1411)', async () => {
  const f = await setup();
  try {
    // agent's registration grants mission:read only, so it cannot obtain an
    // endpoint token for Alice carrying mission:end.
    f.as.control.forms.agent = 'none';
    const fallback = await f.create('agent');
    expect(fallback.refresh_token).toEqual(expect.any(String));
    expect(await f.ask('agent', 'mission:end')).toEqual({ status: 400, error: 'invalid_scope' });
    expect(await f.push('agent', digest(hex()))).toEqual({ status: 400, error: 'invalid_request' });
    expect(await f.end(fallback.mission_id, basic('agent'))).toEqual({ status: 404 });
    // A registration without refresh tokens leaves no form: no Mission.
    f.as.control.refreshless.add('agent');
    const refused = await f.request('agent');
    expect(refused.approved).toEqual({ status: 403, error: 'unauthorized_client' });
    // Under the explicit client-wide policy, client authentication at the
    // endpoint already exercises the ending authorization.
    f.as.control.clientWide.add('agent');
    const none = await f.create('agent');
    expect(none).not.toHaveProperty('refresh_token');
    expect(await f.ask('agent', 'mission:end')).toEqual({ status: 400, error: 'invalid_scope' });
    expect(await f.end(none.mission_id, basic('agent'))).toEqual({ status: 204 });
  } finally {
    await f.close();
  }
});

it('withdrawing mission:end from a registration keeps each Mission\'s form and is not undone by a Mission that needs it (@spec mission-base#lifecycle, #lineage, #2095, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'none';
    const kept = await f.create('worker');
    const pending = await f.approve('worker');
    f.as.control.scopes.worker = [];
    const late = await pending.redeem();
    expect(late).toMatchObject({ status: 200, mission_id: pending.id });
    expect(late).not.toHaveProperty('refresh_token');
    expect(await f.renew(await f.assertion('agent-1', kept.mission_id))).toEqual(bare);
    // Two `none` Missions whose ending needs mission:end do not restore it.
    expect(await f.push('worker', digest(hex()))).toEqual({ status: 400, error: 'invalid_request' });
    expect(await f.ask('worker', 'mission:end')).toEqual({ status: 400, error: 'invalid_scope' });
    // A Mission created now is `refresh`.
    const after = await f.create('worker');
    expect(after.refresh_token).toEqual(expect.any(String));
    // An authorized operator still ends the earlier ones.
    expect(await f.end(kept.mission_id, basic('operator'))).toEqual({ status: 204 });
    expect(await f.end(pending.id, basic('operator'))).toEqual({ status: 204 });
  } finally {
    await f.close();
  }
});

it('a rotated client secret still ends the client\'s Missions and the old secret authenticates nothing (@spec mission-base#lifecycle, #2095, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.peer = 'none';
    const owned = await f.create('peer');
    f.as.control.clientWide.add('peer');
    const wide = await f.create('peer');
    const fresh = f.as.rotate('peer');
    expect(await f.end(wide.mission_id, basic('peer'))).toEqual({ status: 401, error: 'invalid_client' });
    expect(await f.push('peer', digest(hex()))).toEqual({ status: 401, error: 'invalid_client' });
    expect((await f.get(wide.mission_id)).state).toBe('active');
    expect(await f.end(wide.mission_id, basic('peer', fresh))).toEqual({ status: 204 });
    expect(await f.end(owned.mission_id, await f.delegated('peer', 'alice', fresh))).toEqual({
      status: 204,
    });
  } finally {
    await f.close();
  }
});

it('a renewal under a suspended Mission gets mission_refused, consumes nothing and succeeds once the suspension clears (@spec mission-base#gating, #2095, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const first = await f.create('worker');
    const id = first.mission_id;
    const jwt = await f.assertion('agent-1', id);
    f.as.control.suspended.add(id);
    const refused = { status: 400, error: 'mission_refused', mission_refusal: 'suspended' };
    expect(await f.renew(jwt)).toEqual(refused);
    expect(await f.renew(jwt)).toEqual(refused);
    expect((await f.get(id)).state).toBe('suspended');
    expect(await f.introspect(first.access_token)).toEqual({ status: 200, active: false });
    // An invalid assertion, or another principal's, gets the bare refusal.
    expect(await f.renew(await f.assertion('agent-1', id, { aud: 'https://other-as.example' }))).toEqual(bare);
    expect(await f.renew(await f.assertion('agent-2', id))).toEqual(bare);
    // The same assertion, still within its exp, once the suspension clears.
    f.advance(30);
    f.as.control.suspended.delete(id);
    expect(await f.introspect(first.access_token)).toMatchObject({ status: 200, active: true });
    expect(await f.renew(jwt)).toMatchObject({ status: 200, mission_id: id });
    expect(await f.renew(jwt)).toEqual(bare);
    // An ended Mission gets mission_error first, even while suspended.
    f.as.control.suspended.add(id);
    expect(await f.end(id, await f.delegated('worker', 'alice'))).toEqual({ status: 204 });
    expect(await f.renew(await f.assertion('agent-1', id))).toEqual({ ...bare, mission_error: 'revoked' });
  } finally {
    await f.close();
  }
});

it('a renewal grant refused with mission_refused keeps its original expiry: repeated refusals neither consume it nor shorten or extend its lifetime, a retry before that expiry succeeds once the suspension clears, and one at or after it gets the bare invalid_grant (@spec mission-base#gating, #2095, D1417)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const { mission_id: id } = await f.create('worker');
    // Two assertions with the same absolute expiry, 60 seconds from now.
    const expiry = f.now() + 60;
    const early = await f.assertion('agent-1', id);
    const late = await f.assertion('agent-1', id);
    for (const jwt of [early, late]) expect(decodeJwt(jwt).exp).toBe(expiry);
    const refused = { status: 400, error: 'mission_refused', mission_refusal: 'suspended' };
    f.as.control.suspended.add(id);
    // Repeated refusals across most of the lifetime, each presenting both.
    for (const step of [0, 20, 20, 19]) {
      f.advance(step);
      for (const jwt of [early, late]) expect(await f.renew(jwt)).toEqual(refused);
    }
    expect(f.now()).toBe(expiry - 1);
    expect((await f.get(id)).state).toBe('suspended');
    // The suspension clears in the last second: the refused assertion still
    // renews, so no refusal consumed it or shortened its lifetime.
    f.as.control.suspended.delete(id);
    expect(await f.renew(early)).toMatchObject({ status: 200, mission_id: id });
    // At its original expiry the other refused assertion is refused before the
    // Mission gate, with no Mission member, while suspended or not: no refusal
    // extended or reset its lifetime.
    f.advance(1);
    f.as.control.suspended.add(id);
    expect(await f.renew(late)).toEqual(bare);
    f.as.control.suspended.delete(id);
    expect(await f.renew(late)).toEqual(bare);
    f.advance(30);
    expect(await f.renew(late)).toEqual(bare);
    // The Mission is unaffected: a fresh assertion renews it.
    expect(await f.renew(await f.assertion('agent-1', id))).toMatchObject({ status: 200, mission_id: id });
  } finally {
    await f.close();
  }
});

it('a suspension refuses an exchange with invalid_request and mission_refusal, and a first issuance through its code ends the Mission (@spec mission-base#gating, #2095, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'none';
    const first = await f.create('worker');
    f.as.control.suspended.add(first.mission_id);
    const exchanged = {
      grant_type: exchange,
      subject_token_type: access,
      subject_token: first.access_token,
      authorization_details: f.detail(25000),
    };
    expect(await f.token(basic('worker'), exchanged)).toEqual({
      status: 400,
      error: 'invalid_request',
      mission_refusal: 'suspended',
    });
    f.as.control.suspended.delete(first.mission_id);
    expect(await f.token(basic('worker'), exchanged)).toMatchObject({ status: 200 });
    const pending = await f.approve('worker');
    f.as.control.suspended.add(pending.id);
    expect(await pending.redeem()).toEqual({ ...bare, mission_error: 'revoked' });
    expect(await pending.redeem()).toEqual(bare);
    expect((await f.get(pending.id)).state).toBe('terminated');
  } finally {
    await f.close();
  }
});

it('a holder-bound assertion needs a DPoP proof for its key before any Mission diagnostic (@spec mission-base#gating, #2095, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const live = await f.create('worker');
    const gone = await f.create('worker');
    const holder = await generateKeyPair('ES256');
    const other = await generateKeyPair('ES256');
    const jkt = await calculateJwkThumbprint(await exportJWK(holder.publicKey));
    const bound = (id: string) => f.assertion('agent-1', id, { cnf: { jkt } });
    expect(await f.renew(await bound(live.mission_id))).toEqual(bare);
    expect(await f.renew(await bound(live.mission_id), {}, await f.proof(other))).toEqual(bare);
    const t = await f.renew(await bound(live.mission_id), {}, await f.proof(holder));
    expect(t).toMatchObject({ status: 200, token_type: 'DPoP', mission_id: live.mission_id });
    expect(decodeJwt(t.access_token).cnf).toEqual({ jkt });
    expect(await f.end(gone.mission_id, await f.delegated('worker', 'alice'))).toEqual({ status: 204 });
    expect(await f.renew(await bound(gone.mission_id))).toEqual(bare);
    expect(await f.renew(await bound(gone.mission_id), {}, await f.proof(other))).toEqual(bare);
    expect(
      await f.renew(await bound(gone.mission_id), {}, await f.proof(holder, 'https://other-as.example/token')),
    ).toEqual(bare);
    expect(await f.renew(await bound(gone.mission_id), {}, await f.proof(holder))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
  } finally {
    await f.close();
  }
});

it('an opaque token\'s active introspection response carries an exp no later than the Mission\'s expires_at (@spec mission-base#mission-claim, #2095, D1411)', async () => {
  const f = await setup();
  try {
    f.as.control.opaque = true;
    f.as.control.forms.worker = 'none';
    f.as.control.forms.peer = 'grant';
    // Each Mission ends before an access token's own 60 seconds would.
    const none = await f.create('worker', { lifetime: 30 });
    const grant = await f.create('peer', { lifetime: 40 });
    const until = (m: { mission_expires_at: string }) => Date.parse(m.mission_expires_at) / 1000;
    expect(until(none)).toBe(f.now() + 30);
    f.advance(10);
    const narrowed = await f.token(basic('worker'), {
      grant_type: exchange,
      subject_token_type: access,
      subject_token: none.access_token,
      authorization_details: f.detail(25000),
    });
    const renewed = await f.renew(await f.assertion('agent-2', grant.mission_id));
    for (const [t, m] of [
      [none, none],
      [narrowed, none],
      [grant, grant],
      [renewed, grant],
    ]) {
      const shown = await f.introspect(t.access_token);
      expect(shown).toMatchObject({ status: 200, active: true, mission: { id: m.mission_id } });
      expect(shown.exp).toBeLessThanOrEqual(until(m));
    }
    f.advance(20);
    for (const t of [none, narrowed]) expect(await f.introspect(t.access_token)).toEqual({ status: 200, active: false });
    expect(await f.introspect(renewed.access_token)).toMatchObject({ active: true });
    f.advance(10);
    expect(await f.introspect(renewed.access_token)).toEqual({ status: 200, active: false });
  } finally {
    await f.close();
  }
});

// The members Mission Intent, the Approval Ceremony, Commitments and the
// Binding Profile define: request and token response parameters, metadata,
// and Mission members of the record, the claim and introspection.
const layerMembers = [
  'mission_intent',
  'mission_intent_hash',
  'mission_subject',
  'mission_intent_supported',
  'mission_approval_ceremony_supported',
  'mission_commitments_supported',
  'mission_binding_profile_supported',
  'intent',
  'intent_hash',
  'submission_evidence',
  'authority_hash',
  'approval_event_id',
  'approver',
  'subject',
  'authority_source',
  'approver_authentication',
];

it('an external specification builds on the base through its extension points alone: an authorization request parameter carrying a signed instruction, a record member preserving it with the decision, a renewal grant carrying a workload assertion and an ending on withdrawal, with no member of Mission Intent, the Approval Ceremony, Commitments or the Binding Profile in any response (@spec mission-base#extension-points, mission-base#decision, mission-base#lineage, mission-base#lifecycle, #2095, D1415)', async () => {
  seen.length = 0;
  const g = await setup(true);
  try {
    const meta = await wire(`${g.as.url}/.well-known/oauth-authorization-server`, undefined);
    expect(meta).toMatchObject({ status: 200, mission_supported: true, mission_record_endpoint: `${g.as.url}/missions` });
    // agent's registration: the signed input in every request, the `grant`
    // form, renewal by its workload identity agent-0 and an endpoint token
    // carrying mission:end for its resource owner.
    g.as.control.forms.agent = 'grant';
    g.as.control.scopes.agent = ['mission:read', 'mission:end'];
    const one = await g.approve('agent');
    const two = await g.approve('agent');
    const claims: Record<string, unknown>[] = [];
    // Issuance follows the base: the first token response starts the lineage.
    const issue = async (m: typeof one) => {
      const t = await m.redeem();
      expect(t).toMatchObject({ status: 200, mission_id: m.id, authorization_details: JSON.parse(g.detail(50000)) });
      expect(t.mission_expires_at).toBe((await g.get(m.id)).expires_at);
      expect(t).not.toHaveProperty('refresh_token');
      claims.push(decodeJwt(t.access_token));
      return t;
    };
    const first = await issue(one);
    await issue(two);
    expect(claims[0]).toMatchObject({ mission: { id: one.id, issuer: g.as.url }, client_id: 'agent', sub: 'alice' });
    expect((await g.pay(first.access_token, 100)).status).toBe(200);
    // The authenticated resource owner decided, on the signed input she confirmed;
    // the input alone decided nothing.
    expect(one.approved.input).toBe(one.input);
    expect(await g.get(one.id)).toMatchObject({
      status: 200,
      client_id: 'agent',
      sub: 'alice',
      state: 'active',
      decision: { approver: 'alice', input: one.input },
    });
    expect((await g.get(two.id)).decision.input).toBe(two.input);
    // Renewal follows the base: the workload assertion renews the same Mission
    // within the Approved Authority and carries no refresh token.
    g.advance(50);
    const renewed = await g.renew(await g.assertion('agent-0', one.id));
    expect(renewed).toMatchObject({ status: 200, mission_id: one.id, authorization_details: JSON.parse(g.detail(50000)) });
    expect(renewed).not.toHaveProperty('refresh_token');
    claims.push(decodeJwt(renewed.access_token));
    expect((await g.pay(renewed.access_token, 100)).status).toBe(200);
    const active = await g.introspect(renewed.access_token);
    expect(active).toMatchObject({ active: true, mission: { id: one.id, issuer: g.as.url } });
    // Withdrawing one input ends its Mission only.
    g.trust.withdrawn.add(one.instance ?? '');
    expect(await g.renew(await g.assertion('agent-0', one.id))).toEqual({ ...bare, mission_error: 'revoked' });
    expect(await g.introspect(renewed.access_token)).toEqual({ status: 200, active: false });
    expect((await g.get(one.id)).termination).toMatchObject({ reason: 'revoked', cause: 'withdrawn' });
    expect(await g.renew(await g.assertion('agent-0', two.id))).toMatchObject({ status: 200, mission_id: two.id });
    // Ending follows the base: the ending authorization recorded for agent and Alice.
    expect(await g.end(two.id, await g.delegated('agent', 'alice'))).toEqual({ status: 204 });
    expect(await g.renew(await g.assertion('agent-0', two.id))).toEqual({ ...bare, mission_error: 'revoked' });
    expect((await g.get(two.id)).termination).toMatchObject({ reason: 'revoked', cause: 'terminated' });
    // No layer member at any position the layers define it.
    const missions = [...claims, active].map((x) => x.mission as Record<string, unknown>);
    for (const body of [...seen, ...claims, ...missions]) {
      for (const member of layerMembers) expect(body, member).not.toHaveProperty(member);
      expect(body.error).not.toBe('invalid_mission_intent_evidence');
    }
    expect(seen.length).toBeGreaterThan(20);
  } finally {
    await g.close();
  }
});
