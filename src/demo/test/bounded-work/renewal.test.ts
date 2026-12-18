import { createHash, randomBytes } from 'node:crypto';
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { expect, it } from 'vitest';
import { authority } from './authority.js';
import { payments } from './resource.js';

// Renewal forms `grant` and `none`, the fixture's workload renewal grant and
// the ending authorization. Each party reads one test clock fixed at T0.
const digest = (text: string) => createHash('sha256').update(text).digest('base64url');
const basic = (who: string) => `Basic ${Buffer.from(`${who}:test`).toString('base64')}`;
const hex = () => randomBytes(16).toString('hex');
const access = 'urn:ietf:params:oauth:token-type:access_token';
const exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
const jwtBearer = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const WIP = 'https://wip.example';
const T0 = Date.parse('2026-01-15T09:00:00Z') / 1000;
// The uniform refusal of a renewal grant: no Mission member.
const bare = { status: 400, error: 'invalid_grant' };
async function wire(
  url: string,
  authorization: string | undefined,
  fields?: Record<string, string>,
  method = fields ? 'POST' : 'GET',
) {
  const res = await fetch(url, {
    method,
    headers: authorization ? { authorization } : {},
    ...(fields ? { body: new URLSearchParams(fields) } : {}),
  });
  const text = await res.text();
  return { status: res.status, ...(text ? JSON.parse(text) : {}) };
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
  const token = (authorization: string | undefined, fields: Record<string, string>) =>
    wire(meta.token_endpoint, authorization, { resource: rs.url, ...fields });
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
    return { request_uri: par.request_uri as string, instance };
  }
  // PAR by the client and Alice's approval. The Mission exists from here.
  async function approve(client: string, lifetime = 600, limit = 50000) {
    const verifier = randomBytes(32).toString('base64url');
    const signed = external ? await signedPar(digest(verifier), lifetime, limit) : undefined;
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
    const approved = await open(par.request_uri, 'alice');
    expect(approved).toMatchObject({ status: 200, id: expect.any(String), code: expect.any(String) });
    const redeem = () =>
      token(basic(client), {
        grant_type: 'authorization_code',
        code: approved.code,
        code_verifier: verifier,
      });
    return { id: approved.id as string, instance: signed?.instance, redeem };
  }
  async function create(client: string, lifetime?: number, limit?: number) {
    const { id, redeem } = await approve(client, lifetime, limit);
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
  // Presented with no client authentication (RFC 7523).
  const renew = (jwt: string, extra: Record<string, string> = {}) =>
    token(undefined, { grant_type: jwtBearer, assertion: jwt, ...extra });
  const path = (id: string) => `${meta.mission_record_endpoint}/${id}`;
  const credential = async (who: string, scope: string) => {
    const t = await wire(meta.token_endpoint, basic(who), {
      grant_type: 'client_credentials',
      resource: meta.mission_record_endpoint,
      scope,
    });
    expect(t).toMatchObject({ status: 200, scope });
    return `Bearer ${t.access_token}`;
  };
  // An endpoint token issued to the client for the user who authorizes it.
  async function delegated(client: string, user: string) {
    const verifier = randomBytes(32).toString('base64url');
    const par = await wire(meta.pushed_authorization_request_endpoint, basic(client), {
      response_type: 'code',
      client_id: client,
      resource: meta.mission_record_endpoint,
      scope: 'mission:end',
      code_challenge_method: 'S256',
      code_challenge: digest(verifier),
    });
    const { code } = await open(par.request_uri, user);
    const t = await wire(meta.token_endpoint, basic(client), {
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
    approve,
    create,
    assertion,
    renew,
    credential,
    delegated,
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

it('a replayed renewal assertion is refused and two concurrent presentations yield one token (@spec mission-base#gating, #2095, D1409)', async () => {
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
    // After the Mission ends, a replay still gets no Mission member.
    expect(await f.end(mission_id, basic('worker'))).toEqual({ status: 204 });
    expect(await f.renew(last)).toEqual(bare);
    expect(await f.renew(await f.assertion('agent-1', mission_id))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
  } finally {
    await f.close();
  }
});

it('an assertion naming another principal\'s Mission gets the same bare invalid_grant as an unknown Mission (@spec mission-base#lineage, #2095, D1409)', async () => {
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
    // Ended, another principal's Mission still looks unknown.
    expect(await f.end(theirs.mission_id, basic('peer'))).toEqual({ status: 204 });
    expect(await f.renew(await f.assertion('agent-1', theirs.mission_id))).toEqual(unknown);
  } finally {
    await f.close();
  }
});

it('ending one of a principal\'s two Missions leaves the other renewable (@spec mission-base#lineage, #2095, D1409)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const one = await f.create('worker');
    const two = await f.create('worker');
    expect(await f.end(one.mission_id, basic('worker'))).toEqual({ status: 204 });
    expect(await f.renew(await f.assertion('agent-1', one.mission_id))).toEqual({
      ...bare,
      mission_error: 'revoked',
    });
    expect(await f.renew(await f.assertion('agent-1', two.mission_id))).toMatchObject({
      status: 200,
      mission_id: two.mission_id,
    });
    expect((await f.get(two.mission_id)).state).toBe('active');
    // The ending authorization also holds for the client's own endpoint token.
    expect(await f.end(two.mission_id, await f.credential('worker', 'mission:end'))).toEqual({
      status: 204,
    });
    expect((await f.get(two.mission_id)).state).toBe('terminated');
  } finally {
    await f.close();
  }
});

it('a renewal after termination or withdrawal gets invalid_grant with mission_error (@spec mission-base#gating, #2095, D1409)', async () => {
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

it('a client without the ending authorization gets 404 and the Mission stays active (@spec mission-base#lifecycle, #2095, D1409)', async () => {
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
    ])
      expect(await f.end(mission_id, credential)).toEqual(unknown);
    expect((await f.get(mission_id)).state).toBe('active');
  } finally {
    await f.close();
  }
});

it('a later configuration change keeps each Mission\'s form and ending authorization (@spec mission-base#lineage, #2095, D1409)', async () => {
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
    expect(await f.end(refresh.mission_id, basic('worker'))).toEqual({ status: 404 });
    expect((await f.get(refresh.mission_id)).state).toBe('active');
    f.as.control.forms.worker = 'refresh';
    expect(await f.end(none.id, basic('worker'))).toEqual({ status: 204 });
    expect(await f.end(grant.mission_id, basic('worker'))).toEqual({ status: 204 });
  } finally {
    await f.close();
  }
});

it('an expired assertion gets no mission_error while a valid one under the same ended Mission does (@spec mission-base#gating, #2095, D1409)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.worker = 'grant';
    const short = await f.create('worker', 120);
    const revoked = await f.create('worker');
    const early = [
      await f.assertion('agent-1', short.mission_id),
      await f.assertion('agent-1', revoked.mission_id),
    ];
    expect(await f.end(revoked.mission_id, basic('worker'))).toEqual({ status: 204 });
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

it('with shared client credentials only a token for the resource owner ends the Mission (@spec mission-base#lifecycle, #2095, D1409)', async () => {
  const f = await setup();
  try {
    f.as.control.forms.kiosk = 'none';
    f.as.control.shared.add('kiosk');
    const mission = await f.create('kiosk');
    expect(mission).not.toHaveProperty('refresh_token');
    const forAlice = await f.delegated('kiosk', 'alice');
    for (const credential of [
      await f.delegated('kiosk', 'bob'),
      await f.credential('kiosk', 'mission:end'),
      basic('kiosk'),
    ])
      expect(await f.end(mission.mission_id, credential)).toEqual({ status: 404 });
    expect((await f.get(mission.mission_id)).state).toBe('active');
    // Recorded at creation: clearing the flag later does not widen the authorization.
    f.as.control.shared.delete('kiosk');
    expect(await f.end(mission.mission_id, basic('kiosk'))).toEqual({ status: 404 });
    // Alice's token ends only the Mission that holds the authorization.
    f.as.control.forms.kiosk = 'refresh';
    const other = await f.create('kiosk');
    expect(await f.end(other.mission_id, forAlice)).toEqual({ status: 404 });
    expect(await f.end(mission.mission_id, forAlice)).toEqual({ status: 204 });
    expect((await f.get(mission.mission_id)).state).toBe('terminated');
  } finally {
    await f.close();
  }
});
