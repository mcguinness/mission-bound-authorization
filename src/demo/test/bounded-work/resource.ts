import { Hono } from 'hono';
import { jwtVerify } from 'jose';
import { listen } from './transport.js';

// A separate consumer. It knows only the trusted issuer, payment type,
// the selected association check, and its own resource metadata.
export async function payments(
  issuer: string,
  key: CryptoKey,
  clock: () => number,
  mode: 'local' | 'introspect',
  schema: boolean,
) {
  const app = new Hono();
  const resource = await listen(app);
  const ended = new Set<string>();
  const metadata = '/.well-known/oauth-protected-resource';
  app.get(metadata, (c) =>
    c.json({ resource: resource.url, mission_required: true, authorization_servers: [issuer] }),
  );
  app.post('/pay', async (c) => {
    const token = c.req.header('authorization')?.match(/^Bearer (\S+)$/)?.[1];
    if (!token) return c.body(null, 401);
    try {
      const claims =
        mode === 'local'
          ? (
              await jwtVerify(token, key, {
                algorithms: ['EdDSA'],
                issuer,
                audience: resource.url,
                typ: 'at+jwt',
                requiredClaims: ['exp', 'iat', 'client_id', 'sub', 'jti'],
                currentDate: new Date(clock() * 1000),
              })
            ).payload
          : await fetch(`${issuer}/introspect`, {
              method: 'POST',
              headers: { authorization: `Basic ${Buffer.from('rs:test').toString('base64')}` },
              body: new URLSearchParams({ token }),
            }).then(async (r) => (r.ok ? r.json() : null));
      if (
        !claims ||
        claims.iss !== issuer ||
        claims.aud !== resource.url ||
        !Number.isInteger(claims.exp) ||
        claims.exp <= clock() ||
        (mode === 'local' ? claims.exp - claims.iat > 60 : claims.active !== true)
      )
        return c.body(null, 401);
      const ref = claims.mission;
      if (!ref) {
        c.header(
          'WWW-Authenticate',
          `Bearer error="invalid_token", mission_denial="mission_required", resource_metadata="${resource.url}${metadata}"`,
        );
        return c.body(null, 401);
      }
      if (ref.issuer !== issuer || typeof ref.id !== 'string' || !ref.id || ended.has(ref.id))
        return c.body(null, 401);
      const t = await c.req.json();
      const a = claims.authorization_details;
      if (
        (schema && (!claims.work_id || t.work_id !== claims.work_id)) ||
        !Array.isArray(a) ||
        a.length !== 1
      )
        return c.body(null, 403);
      const e = a[0];
      if (
        e?.type !== 'https://pay.example/types/fixed' ||
        Object.keys(e).length !== 6 ||
        e.locations?.length !== 1 ||
        e.locations[0] !== resource.url ||
        e.actions?.length !== 1 ||
        e.actions[0] !== 'pay' ||
        e.merchant !== 'shop' ||
        e.currency !== 'USD' ||
        e.merchant !== t.merchant ||
        e.currency !== t.currency ||
        !Number.isSafeInteger(e.max_minor) ||
        !Number.isSafeInteger(t.amount) ||
        t.amount <= 0 ||
        t.amount > e.max_minor
      )
        return c.body(null, 403);
      return c.json({ accepted: true, mission: ref });
    } catch {
      return c.body(null, 401);
    }
  });
  return {
    ...resource,
    notify: (iss: string, id: string) => {
      if (iss === issuer) ended.add(id);
    },
  };
}
