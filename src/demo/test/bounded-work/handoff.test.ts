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
async function handoff(path: 'exchange' | 'direct') {
  const folder = mkdtempSync(join(tmpdir(), 'mission-proof-'));
  const db = new DatabaseSync(join(folder, 'authority.db'));
  const file = join(folder, 'consumer.db');
  let journal = new DatabaseSync(file);
  db.exec(
    "CREATE TABLE work(id TEXT PRIMARY KEY, active INTEGER, ceiling INTEGER); INSERT INTO work VALUES ('W',1,50000); CREATE TABLE grants(id TEXT PRIMARY KEY, deadline INTEGER, ceiling INTEGER, result TEXT, reservation TEXT)",
  );
  journal.exec('CREATE TABLE prepared(id TEXT PRIMARY KEY, token TEXT, delivered INTEGER)');
  const authority = generateKeyPairSync('ed25519'),
    receiver = generateKeyPairSync('ed25519'),
    holder = generateKeyPairSync('ed25519');
  const jkt = await calculateJwkThumbprint(await exportJWK(holder.publicKey));
  const consumer = 'https://consumer.example',
    target = 'https://pay.example',
    secret = randomUUID(),
    operator = randomUUID();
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
  const source = await new SignJWT({ mission: { issuer, id: 'W' }, max: 40000, cnf: { jkt } })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'at+jwt' })
    .setIssuer(issuer)
    .setAudience(target)
    .setExpirationTime(now() + 120)
    .sign(authority.privateKey);
  a.post('/mint', async (c) => {
    if (c.req.header('authorization') !== `Bearer ${operator}`) return c.json({}, 403);
    let max = 50000,
      deadline = now() + 90;
    if (path === 'exchange') {
      const { payload } = await jwtVerify((await c.req.json()).source, authority.publicKey, {
        issuer,
        audience: target,
        typ: 'at+jwt',
        currentDate: at,
      });
      max = Number(payload.max);
      deadline = Math.min(deadline, payload.exp!);
    }
    const id = randomUUID();
    const token = await new SignJWT({
      mission: { issuer, id: 'W', expires_at: missionDeadline },
      sub: 'alice',
      authorization_details: [entry(max)],
      client_id: 'agent',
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
        'INSERT INTO grants SELECT ?,?,?,NULL,NULL FROM work WHERE id=? AND active=1 AND ceiling>=?',
      )
      .run(id, deadline, max, 'W', max);
    return ok.changes ? c.json({ id, token }) : c.json({}, 409);
  });
  a.post('/policy', async (c) => {
    if (c.req.header('authorization') !== `Bearer ${operator}`) return c.json({}, 403);
    const { max, end } = await c.req.json();
    db.prepare('UPDATE work SET ceiling=min(ceiling,?), active=min(active,?)').run(
      max,
      end ? 0 : 1,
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
  let partition = false;
  a.post('/decision', async (c) => {
    if (c.req.header('authorization') !== `Bearer ${secret}`) return c.json({}, 403);
    if (partition) return c.json({}, 503);
    const { id, result, max, deadline, code, recover } = await c.req.json();
    const ref = hash(
      JSON.stringify([consumer, issuer, 'W', id, 'agent', jkt, target, max, deadline, result]),
    );
    if (recover) {
      const ok = db
        .prepare("SELECT 1 FROM grants WHERE id=? AND result=? AND deadline>? AND EXISTS(SELECT 1 FROM work WHERE id='W' AND active=1 AND ceiling>=?)")
        .get(id, ref, now(), max);
      return ok ? c.json({ ref }) : c.json({}, 409);
    }
    // One write orders release with competing consumption, revocation and policy.
    const ok = db
      .prepare(
        "UPDATE grants SET result=? WHERE id=? AND result IS NULL AND reservation IS ? AND deadline>=? AND ?>? AND ceiling>=? AND EXISTS(SELECT 1 FROM work WHERE id='W' AND active=1 AND ceiling>=?)",
      )
      .run(ref, id, code ? hash(code) : null, deadline, deadline, now(), max, max);
    return ok.changes ? c.json({ ref }) : c.json({}, 409);
  });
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
        const expected = hash(JSON.stringify([consumer, issuer, 'W', id, 'agent', jkt, target, max, deadline, result]));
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
  const mint = () => post(issuer, '/mint', { source }, operator);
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
    partition = true;
    const failed = await redeem(one.url, stranded.token);
    expect(failed.status).toBe(503);
    expect(failed.access_token).toBeUndefined();
    expect(journal.prepare('SELECT delivered FROM prepared WHERE id=?').get(stranded.id)?.delivered).toBe(0);
    // No new preparation may race an unresolved result.
    expect((await redeem(two.url, stranded.token)).status).toBe(409);
    partition = false;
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
    partition = true;
    expect((await post(issuer, '/decision', query, secret)).status).toBe(503);
    expect(journal.prepare('SELECT delivered FROM prepared WHERE id=?').get(lost.id)?.delivered).toBe(0);
    partition = false;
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
    await origin.close();
    journal.close();
    db.close();
    rmSync(folder, { recursive: true, force: true });
  }
}
it('serializes exchange handoffs with narrowing, ending, replay and lost replies', async () => {
  await handoff('exchange');
});
it('serializes direct handoffs with narrowing, ending, replay and lost replies', async () => {
  await handoff('direct');
});
