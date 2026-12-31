import { createHash } from 'node:crypto';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { expect, it } from 'vitest';

// Proposed Pattern B mapping, without delegation. All protocol fields below
// the confirmation boundary are test inputs, not new registered parameters.
const iss = 'https://origin.example';
const aud = 'https://as.example';
const resource = 'https://pay.example';
const hash = (v: string) => createHash('sha256').update(v).digest('base64url');
// A fixed instant well before the run date. No verification reads the host clock.
const T0 = Date.parse('2026-01-15T09:00:00Z') / 1000;
const currentDate = new Date(T0 * 1000);
it('requires proof of the accepted PAR input and an accountable decision', async () => {
  const issuer = await generateKeyPair('ES256');
  const client = await generateKeyPair('ES256');
  const jkt = await calculateJwkThumbprint(await exportJWK(client.publicKey));
  const input = (approval_context: string) =>
    new SignJWT({
      client_id: 'agent',
      cnf: { jkt },
      intent: { intent_id: 'mandate', approval_context },
      authorization_details: [
        {
          type: 'https://pay.example/types/fixed',
          locations: [resource],
          actions: ['pay'],
          merchant: 'shop',
          currency: 'USD',
          max_minor: 50000,
        },
      ],
    })
      .setIssuer(iss)
      .setSubject('alice')
      .setAudience(aud)
      .setJti('instance')
      .setIssuedAt(T0)
      .setExpirationTime(T0 + 60)
      .setProtectedHeader({ alg: 'ES256', typ: 'intent+jwt' })
      .sign(issuer.privateKey);
  const verify = async (jwt: string, max: number, localApproval: boolean, revoked: Set<string>) => {
    const { payload: p } = await jwtVerify(jwt, issuer.publicKey, {
      issuer: iss,
      audience: aud,
      typ: 'intent+jwt',
      algorithms: ['ES256'],
      requiredClaims: ['exp', 'jti', 'sub', 'iat'],
      currentDate,
    });
    const intent = p.intent as { intent_id: string; approval_context: string };
    const entries = p.authorization_details as { max_minor: number }[];
    if (!['attested_instruction', 'explicit_consent_ui'].includes(intent.approval_context))
      throw Error('unsupported provenance');
    if (intent.approval_context === 'attested_instruction' && !localApproval)
      throw Error('approval required');
    if (revoked.has(intent.intent_id) || revoked.has(p.jti!)) throw Error('withdrawn');
    if (!Number.isSafeInteger(max) || max <= 0 || max >= entries[0]?.max_minor)
      throw Error('strict subset');
    return { input: hash(jwt), id: 'approved-1', issuer: aud };
  };
  const jwt = await input('attested_instruction');
  const requested = 25000;
  const proof = await new SignJWT({ ath: hash(jwt), requested })
    .setAudience(aud)
    .setExpirationTime(T0 + 30)
    .setProtectedHeader({ alg: 'ES256' })
    .sign(client.privateKey);
  const holder = await jwtVerify(proof, client.publicKey, { audience: aud, currentDate });
  expect(holder.payload).toMatchObject({ ath: hash(jwt), requested });
  expect((await jwtVerify(jwt, issuer.publicKey, { currentDate })).payload.cnf).toEqual({ jkt });
  await expect(verify(jwt, requested, false, new Set())).rejects.toThrow('approval required');
  await expect(
    verify(await input('device_attested_instruction'), requested, true, new Set()),
  ).rejects.toThrow('unsupported provenance');
  await expect(verify(jwt, 50000, true, new Set())).rejects.toThrow('strict subset');
  const confirm = (result: { input?: string; id: string; issuer: string }) => {
    if (result.issuer !== aud || result.id !== 'approved-1' || result.input !== hash(jwt))
      throw Error('unconfirmed input');
  };
  const result = await verify(jwt, requested, true, new Set());
  confirm(result);
  expect(() => confirm({ issuer: aud, id: result.id })).toThrow('unconfirmed input');
  expect(() => confirm({ ...result, input: hash('another') })).toThrow('unconfirmed input');
  for (const id of ['mandate', 'instance'])
    await expect(verify(jwt, requested, true, new Set([id]))).rejects.toThrow('withdrawn');
});
