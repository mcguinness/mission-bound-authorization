import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { calculateJwkThumbprint, exportJWK, jwtVerify, SignJWT } from 'jose';
import { expect, it } from 'vitest';
import { listen } from './transport.js';

// One decision database at the authority. Receivers share a separate
// preparation journal. Only a receiver authenticated to the authority can
// ask about the exact result. All listeners are loopback-only test fixtures.
const hash = (s: string) => createHash('sha256').update(s).digest('base64url');
// A fixed instant well before the run date. No verification reads the host clock.
const T0 = Date.parse('2026-01-15T09:00:00Z') / 1000;
const at = new Date(T0 * 1000);
async function post(url: string, path: string, value: unknown, secret = '') {
  const r = await fetch(url + path, {
    method: 'POST',
    headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json' },
    body: JSON.stringify(value),
  });
  return { status: r.status, ...(await r.json()) };
}
// The issuing authority. Each Mission has a recorded client and a renewal form
// fixed at creation: W is `refresh`, N is `none`. A requester authenticates as
// a client with its own credential; the operator sets policy.
async function issuance(path: 'exchange' | 'direct') {
  const folder = mkdtempSync(join(tmpdir(), 'mission-proof-'));
  const db = new DatabaseSync(join(folder, 'authority.db'));
  db.exec(
    "CREATE TABLE work(id TEXT PRIMARY KEY, active INTEGER, ceiling INTEGER, client TEXT, form TEXT); INSERT INTO work VALUES ('W',1,50000,'agent','refresh'), ('N',1,50000,'agent','none'); CREATE TABLE grants(id TEXT PRIMARY KEY, mission TEXT, deadline INTEGER, ceiling INTEGER, result TEXT, reservation TEXT)",
  );
  const authority = generateKeyPairSync('ed25519'),
    holder = generateKeyPairSync('ed25519');
  const jkt = await calculateJwkThumbprint(await exportJWK(holder.publicKey));
  const consumer = 'https://consumer.example',
    target = 'https://pay.example',
    secret = randomUUID(),
    operator = randomUUID(),
    agent = randomUUID(),
    peer = randomUUID();
  const requesters = new Map<string, string>([
    [agent, 'agent'],
    [peer, 'peer'],
  ]);
  const control = { partition: false };
  const a = new Hono();
  const origin = await listen(a);
  const now = () => T0;
  const issuer = origin.url;
  const missionDeadline = new Date((now() + 600) * 1000).toISOString();
  const entry = (max_minor: number) => ({
    type: 'https://pay.example/types/fixed',
    actions: ['pay'],
    locations: [target],
    currency: 'USD',
    merchant: 'shop',
    max_minor,
  });
  const type = path === 'exchange' ? 'mission-carrying-token+jwt' : 'mission-issuance-grant+jwt';
  // An access token issued to a client under a Mission: the subject token of an exchange.
  const subject = (id: string, exp: number, client = 'agent') =>
    new SignJWT({ mission: { issuer, id }, client_id: client, max: 40000, cnf: { jkt } })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'at+jwt' })
      .setIssuer(issuer)
      .setAudience(target)
      .setExpirationTime(exp)
      .sign(authority.privateKey);
  const source = await subject('W', now() + 120);
  a.post('/mint', async (c) => {
    const bearer = /^Bearer (\S+)$/.exec(c.req.header('authorization') ?? '')?.[1];
    const requester = requesters.get(bearer ?? '');
    if (!requester) return c.json({}, 403);
    const body = await c.req.json();
    let max = 50000,
      deadline = now() + 90,
      mission = String(body.mission);
    if (path === 'exchange') {
      const { payload } = await jwtVerify(body.source, authority.publicKey, {
        issuer,
        audience: target,
        typ: 'at+jwt',
        currentDate: at,
      });
      mission = String((payload.mission as { id?: unknown }).id);
      // Only the Mission's client exchanges, and only a subject token issued to it.
      const work = db.prepare('SELECT client FROM work WHERE id=?').get(mission);
      if (payload.client_id !== requester || work?.client !== requester) return c.json({}, 403);
      max = Number(payload.max);
      deadline = Math.min(deadline, payload.exp!);
    } else {
      // A direct grant comes from the Mission's record. Anyone but its recorded
      // client gets the same not_found as an unknown Mission; the recorded
      // client of a `none` Mission gets invalid_request. Token Exchange above
      // still carries a `none` Mission, no later than its subject token.
      const work = db.prepare('SELECT client, form FROM work WHERE id=?').get(mission);
      if (!work || work.client !== requester) return c.json({ error: 'not_found' }, 404);
      if (work.form === 'none') return c.json({ error: 'invalid_request' }, 400);
    }
    const id = randomUUID();
    const token = await new SignJWT({
      mission: { issuer, id: mission, expires_at: missionDeadline },
      sub: 'alice',
      authorization_details: [entry(max)],
      client_id: requester,
      cnf: { jkt },
      max,
      resource: target,
    })
      .setProtectedHeader({ alg: 'EdDSA', typ: type })
      .setIssuer(issuer)
      .setIssuedAt(now())
      .setJti(id)
      .setAudience(consumer)
      .setExpirationTime(deadline)
      .sign(authority.privateKey);
    const ok = db
      .prepare(
        'INSERT INTO grants SELECT ?,?,?,?,NULL,NULL FROM work WHERE id=? AND active=1 AND ceiling>=?',
      )
      .run(id, mission, deadline, max, mission, max);
    return ok.changes ? c.json({ id, token }) : c.json({}, 409);
  });
  a.post('/policy', async (c) => {
    if (c.req.header('authorization') !== `Bearer ${operator}`) return c.json({}, 403);
    const { max, end, mission = 'W' } = await c.req.json();
    db.prepare('UPDATE work SET ceiling=min(ceiling,?), active=min(active,?) WHERE id=?').run(
      max,
      end ? 0 : 1,
      mission,
    );
    return c.json({});
  });
  a.post('/reserve', async (c) => {
    if (c.req.header('authorization') !== `Bearer ${secret}` || path !== 'direct')
      return c.json({}, 403);
    const { id, code } = await c.req.json();
    const ok = db
      .prepare(
        'UPDATE grants SET reservation=? WHERE id=? AND reservation IS NULL AND result IS NULL AND deadline>?',
      )
      .run(hash(code), id, now());
    return ok.changes ? c.json({}) : c.json({}, 409);
  });
  a.post('/decision', async (c) => {
    if (c.req.header('authorization') !== `Bearer ${secret}`) return c.json({}, 403);
    if (control.partition) return c.json({}, 503);
    const { id, result, max, deadline, code, recover } = await c.req.json();
    const mission = db.prepare('SELECT mission FROM grants WHERE id=?').get(id)?.mission;
    const ref = hash(
      JSON.stringify([consumer, issuer, mission, id, 'agent', jkt, target, max, deadline, result]),
    );
    if (recover) {
      const ok = db
        .prepare('SELECT 1 FROM grants WHERE id=? AND result=? AND deadline>? AND EXISTS(SELECT 1 FROM work WHERE work.id=grants.mission AND active=1 AND ceiling>=?)')
        .get(id, ref, now(), max);
      return ok ? c.json({ ref }) : c.json({}, 409);
    }
    // One write orders release with competing consumption, revocation and policy.
    const ok = db
      .prepare(
        'UPDATE grants SET result=? WHERE id=? AND result IS NULL AND reservation IS ? AND deadline>=? AND ?>? AND ceiling>=? AND EXISTS(SELECT 1 FROM work WHERE work.id=grants.mission AND active=1 AND ceiling>=?)',
      )
      .run(ref, id, code ? hash(code) : null, deadline, deadline, now(), max, max);
    return ok.changes ? c.json({ ref }) : c.json({}, 409);
  });
  return {
    folder,
    db,
    authority,
    holder,
    jkt,
    consumer,
    target,
    secret,
    operator,
    agent,
    peer,
    control,
    issuer,
    now,
    missionDeadline,
    entry,
    type,
    source,
    subject,
    close: async () => {
      await origin.close();
      db.close();
      rmSync(folder, { recursive: true, force: true });
    },
  };
}
async function handoff(path: 'exchange' | 'direct') {
  const s = await issuance(path);
  const { db, authority, holder, jkt, consumer, target, secret, operator, control, issuer } = s;
  const { now, missionDeadline, entry, type, source } = s;
  const file = join(s.folder, 'consumer.db');
  let journal = new DatabaseSync(file);
  journal.exec('CREATE TABLE prepared(id TEXT PRIMARY KEY, token TEXT, delivered INTEGER)');
  const receiver = generateKeyPairSync('ed25519');
  let beforeCommit = async () => {};
  let loseReply = false;
  const recv = () => {
    const app = new Hono();
    app.post('/token', async (c) => {
      try {
        const { grant, proof, max, code } = await c.req.json();
        const { payload: p } = await jwtVerify(grant, authority.publicKey, {
          algorithms: ['EdDSA'],
          typ: type,
          issuer,
          audience: consumer,
          currentDate: at,
        });
        const { payload: h } = await jwtVerify(proof, holder.publicKey, {
          algorithms: ['EdDSA'],
          typ: 'example-proof+jwt',
          audience: consumer,
          currentDate: at,
        });
        if (
          h.ath !== hash(grant) ||
          h.max !== max ||
          h.code !== code ||
          p.client_id !== 'agent' ||
          (p.cnf as { jkt: string }).jkt !== jkt ||
          JSON.stringify(p.authorization_details) !== JSON.stringify([entry(Number(p.max))]) ||
          (p.mission as { expires_at?: string }).expires_at !== missionDeadline ||
          !Number.isSafeInteger(max) ||
          max <= 0 ||
          max > Number(p.max)
        )
          return c.json({}, 400);
        const id = p.jti!,
          deadline = Math.min(now() + 45, p.exp!);
        const token = await new SignJWT({
          mission: p.mission,
          authorization_details: [entry(max)],
          cnf: { jkt },
          client_id: 'agent',
          max,
        })
          .setProtectedHeader({ alg: 'EdDSA', typ: 'at+jwt' })
          .setIssuer(consumer)
          .setAudience(target)
          .setExpirationTime(deadline)
          .setJti(randomUUID())
          .sign(receiver.privateKey);
        if (
          !journal.prepare('INSERT OR IGNORE INTO prepared VALUES (?,?,0)').run(id, token).changes
        )
          return c.json({}, 409);
        await beforeCommit();
        // Transport failure is ambiguous. Keep the exact preparation for
        // recovery and never release on timeout, 5xx or a different result.
        const result = hash(token);
        const mission = (p.mission as { id: string }).id;
        const expected = hash(JSON.stringify([consumer, issuer, mission, id, 'agent', jkt, target, max, deadline, result]));
        const decision = await post(issuer, '/decision', { id, deadline, max, result, code }, secret).catch(() => undefined);
        if (decision?.status === 409) {
          journal.prepare('DELETE FROM prepared WHERE id=? AND delivered=0').run(id);
          return c.json({}, 409);
        }
        if (decision?.status !== 200 || decision.ref !== expected) return c.json({}, 503);
        if (loseReply) return c.json({}, 503);
        journal.prepare('UPDATE prepared SET delivered=1 WHERE id=?').run(id);
        return c.json({ access_token: token });
      } catch {
        return c.json({}, 400);
      }
    });
    return listen(app);
  };
  const one = await recv(),
    two = await recv();
  const mint = () => post(issuer, '/mint', { source, mission: 'W' }, s.agent);
  async function redeem(url: string, grant: string, max = 20000, code?: string) {
    const proof = await new SignJWT({ ath: hash(grant), max, code })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'example-proof+jwt' })
      .setAudience(consumer)
      .setExpirationTime(now() + 30)
      .sign(holder.privateKey);
    return post(url, '/token', { grant, proof, max, code });
  }
  try {
    const g = await mint(),
      lost = await mint(),
      narrow = await mint(),
      revoked = await mint();
    const checked = await jwtVerify(g.token, authority.publicKey, {
      issuer,
      audience: consumer,
      typ: type,
      currentDate: at,
    });
    // The run uses the fixed instant, not the host clock.
    expect(checked.payload.iat).toBe(1768467600);
    expect(checked.payload.mission).toEqual({ issuer, id: 'W', expires_at: missionDeadline });
    expect(checked.payload.authority_hash).toBeUndefined();
    expect(checked.payload.exp).toBeLessThanOrEqual(Date.parse(missionDeadline) / 1000);
    expect(checked.payload.authorization_details).toEqual([
      entry(path === 'exchange' ? 40000 : 50000),
    ]);
    expect((await post(one.url, '/token', { grant: g.token, max: 1, proof: 'wrong' })).status).toBe(
      400,
    );
    if (path === 'direct') {
      expect(
        (await post(issuer, '/reserve', { id: g.id, code: 'reservation' }, secret)).status,
      ).toBe(200);
      expect((await redeem(one.url, g.token)).status).toBe(409);
    }
    const race = await Promise.all(
      [one, two].map((r) =>
        redeem(r.url, g.token, 20000, path === 'direct' ? 'reservation' : undefined),
      ),
    );
    expect(race.map((x) => x.status).sort()).toEqual([200, 409]);
    const winner = race.find((x) => x.status === 200);
    expect(winner.refresh_token).toBeUndefined();
    const { payload } = await jwtVerify(winner.access_token, receiver.publicKey, {
      issuer: consumer,
      audience: target,
      currentDate: at,
    });
    expect(payload).toMatchObject({ mission: { issuer, id: 'W' }, max: 20000, cnf: { jkt } });
    expect(payload.mission).toEqual(checked.payload.mission);
    expect(payload.authorization_details).toEqual([entry(20000)]);
    expect(payload.exp).toBeLessThanOrEqual(checked.payload.exp!);
    expect(payload.authority_hash).toBeUndefined();
    const stranded = await mint();
    control.partition = true;
    const failed = await redeem(one.url, stranded.token);
    expect(failed.status).toBe(503);
    expect(failed.access_token).toBeUndefined();
    expect(journal.prepare('SELECT delivered FROM prepared WHERE id=?').get(stranded.id)?.delivered).toBe(0);
    // No new preparation may race an unresolved result.
    expect((await redeem(two.url, stranded.token)).status).toBe(409);
    control.partition = false;
    expect(db.prepare('SELECT result FROM grants WHERE id=?').get(stranded.id)?.result).toBeNull();
    loseReply = true;
    expect((await redeem(one.url, lost.token)).status).toBe(503);
    journal.close();
    journal = new DatabaseSync(file);
    const record = journal
      .prepare('SELECT token FROM prepared WHERE id=? AND delivered=0')
      .get(lost.id)!;
    const result = String(record.token);
    const original = (
      await jwtVerify(result, receiver.publicKey, {
        issuer: consumer,
        audience: target,
        currentDate: at,
      })
    ).payload;
    const query = {
      recover: true,
      id: lost.id,
      max: original.max,
      deadline: original.exp,
      result: hash(result),
    };
    expect((await post(issuer, '/decision', query, operator)).status).toBe(403);
    control.partition = true;
    expect((await post(issuer, '/decision', query, secret)).status).toBe(503);
    expect(journal.prepare('SELECT delivered FROM prepared WHERE id=?').get(lost.id)?.delivered).toBe(0);
    control.partition = false;
    expect(
      (await post(issuer, '/decision', { ...query, result: hash('different') }, secret)).status,
    ).toBe(409);
    const recovered = await post(issuer, '/decision', query, secret);
    expect(recovered.status).toBe(200);
    expect(recovered.ref).toBe(hash(JSON.stringify([
      consumer, issuer, 'W', lost.id, 'agent', jkt, target, original.max, original.exp, hash(result),
    ])));
    expect(
      journal.prepare('UPDATE prepared SET delivered=1 WHERE id=? AND delivered=0').run(lost.id)
        .changes,
    ).toBe(1);
    expect((await redeem(two.url, lost.token)).status).toBe(409);
    loseReply = false;
    beforeCommit = async () => {
      await post(issuer, '/policy', { max: 10000 }, operator);
    };
    expect((await redeem(one.url, narrow.token)).status).toBe(409);
    expect((await post(issuer, '/decision', query, secret)).status).toBe(409);
    expect((await redeem(two.url, narrow.token, 5000)).status).toBe(200);
    beforeCommit = async () => {
      await post(issuer, '/policy', { max: 10000, end: true }, operator);
    };
    expect((await redeem(one.url, revoked.token, 5000)).status).toBe(409);
    expect((await mint()).status).toBe(409);
    expect(db.prepare('SELECT count(*) AS n FROM grants WHERE result IS NOT NULL').get()?.n).toBe(
      3,
    );
  } finally {
    await one.close();
    await two.close();
    journal.close();
    await s.close();
  }
}
it('serializes exchange handoffs with narrowing, ending, replay and lost replies', async () => {
  await handoff('exchange');
});
it('serializes direct handoffs with narrowing, ending, replay and lost replies', async () => {
  await handoff('direct');
});
it('a none Mission gets no direct grant: its recorded client gets invalid_request and any other requester not_found (@spec issuance-grant#minting-rules, #minting-errors, #2095, D1411)', async () => {
  const s = await issuance('direct');
  try {
    const mint = (credential: string, mission: string) =>
      post(s.issuer, '/mint', { mission }, credential);
    const count = () => s.db.prepare('SELECT count(*) AS n FROM grants').get()?.n;
    expect(await mint(s.agent, 'N')).toEqual({ status: 400, error: 'invalid_request' });
    const unknown = await mint(s.agent, 'X');
    expect(unknown).toEqual({ status: 404, error: 'not_found' });
    for (const mission of ['N', 'W', 'X']) expect(await mint(s.peer, mission)).toEqual(unknown);
    expect(count()).toBe(0);
    // The same client still gets a direct grant from its `refresh` Mission.
    expect(await mint(s.agent, 'W')).toMatchObject({ status: 200, token: expect.any(String) });
    expect(count()).toBe(1);
  } finally {
    await s.close();
  }
});
it('a none Mission still gets a carrying token by exchange that expires no later than its subject token (@spec mission-base#lineage, #2095, D1411)', async () => {
  const s = await issuance('exchange');
  try {
    // N's subject token expires before the issuer's own 90-second bound.
    const source = await s.subject('N', s.now() + 45);
    const carried = await post(s.issuer, '/mint', { source }, s.agent);
    expect(carried).toMatchObject({ status: 200, token: expect.any(String) });
    const { payload } = await jwtVerify(carried.token, s.authority.publicKey, {
      issuer: s.issuer,
      audience: s.consumer,
      typ: 'mission-carrying-token+jwt',
      currentDate: at,
    });
    expect(payload.mission).toEqual({ issuer: s.issuer, id: 'N', expires_at: s.missionDeadline });
    expect(payload.authorization_details).toEqual([s.entry(40000)]);
    expect(payload.exp).toBeLessThanOrEqual(s.now() + 45);
  } finally {
    await s.close();
  }
});
it('another authenticated client can neither mint a direct grant for a Mission it is not the client of nor exchange a token issued to another client (@spec issuance-grant#minting-rules, mission-base#exchange, #2095, D1411)', async () => {
  const count = (s: Awaited<ReturnType<typeof issuance>>) =>
    s.db.prepare('SELECT count(*) AS n FROM grants').get()?.n;
  const direct = await issuance('direct');
  try {
    const mint = (credential: string) => post(direct.issuer, '/mint', { mission: 'W' }, credential);
    expect(await mint(direct.peer)).toEqual({ status: 404, error: 'not_found' });
    expect(await mint(randomUUID())).toEqual({ status: 403 });
    expect(count(direct)).toBe(0);
    expect(await mint(direct.agent)).toMatchObject({ status: 200, token: expect.any(String) });
    expect(count(direct)).toBe(1);
  } finally {
    await direct.close();
  }
  const exchange = await issuance('exchange');
  try {
    const mint = (source: string, credential: string) =>
      post(exchange.issuer, '/mint', { source }, credential);
    // W's client is agent. One token is issued to agent, one to peer.
    const toPeer = await exchange.subject('W', exchange.now() + 60, 'peer');
    expect(await mint(exchange.source, exchange.peer)).toEqual({ status: 403 });
    expect(await mint(toPeer, exchange.agent)).toEqual({ status: 403 });
    expect(await mint(toPeer, exchange.peer)).toEqual({ status: 403 });
    expect(await mint(exchange.source, randomUUID())).toEqual({ status: 403 });
    expect(count(exchange)).toBe(0);
    expect(await mint(exchange.source, exchange.agent)).toMatchObject({
      status: 200,
      token: expect.any(String),
    });
    expect(count(exchange)).toBe(1);
  } finally {
    await exchange.close();
  }
});
