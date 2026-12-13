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
  // Endings the issuer reported over an authenticated channel, with any reason.
  const ended = new Map<string, string | undefined>();
  const metadata = '/.well-known/oauth-protected-resource';
  app.get(metadata, (c) =>
    c.json({ resource: resource.url, mission_required: true, authorization_servers: [issuer] }),
  );
  // Validates the token itself or by introspection; null when it fails.
  async function validate(token: string) {
    try {
      return mode === 'local'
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
    } catch {
      return null;
    }
  }
  app.post('/pay', async (c) => {
    // Every challenge names this resource's metadata (RFC 9728 Section 5.1).
    const deny = (status: 401 | 403, ...attributes: string[]) => {
      const location = `resource_metadata="${resource.url}${metadata}"`;
      c.header('WWW-Authenticate', `Bearer ${[...attributes, location].join(', ')}`);
      return c.body(null, status);
    };
    const invalid = 'error="invalid_token"';
    const token = c.req.header('authorization')?.match(/^Bearer (\S+)$/)?.[1];
    // No credentials: a challenge without an error code (RFC 6750 Section 3.1).
    if (!token) return deny(401);
    const claims = await validate(token);
    if (
      !claims ||
      claims.iss !== issuer ||
      claims.aud !== resource.url ||
      !Number.isInteger(claims.exp) ||
      claims.exp <= clock() ||
      (mode === 'local' ? claims.exp - claims.iat > 60 : claims.active !== true)
    )
      return deny(401, invalid);
    const ref = claims.mission;
    if (!ref) return deny(401, invalid, 'mission_denial="mission_required"');
    if (ref.issuer !== issuer || typeof ref.id !== 'string' || !ref.id) return deny(401, invalid);
    // An ended Mission takes precedence over every other refusal.
    if (ended.has(ref.id)) {
      const reason = ended.get(ref.id);
      return deny(401, invalid, ...(reason ? [`mission_error="${reason}"`] : []));
    }
    const t = await c.req.json().catch(() => null);
    if (!t || typeof t !== 'object') return c.body(null, 400);
    const scope = 'error="insufficient_scope"';
    const a = claims.authorization_details;
    if (
      (schema && (!claims.work_id || t.work_id !== claims.work_id)) ||
      !Array.isArray(a) ||
      a.length !== 1
    )
      return deny(403, scope);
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
      return deny(403, scope);
    return c.json({ accepted: true, mission: ref });
  });
  return {
    ...resource,
    notify: (iss: string, id: string, reason?: string) => {
      if (iss === issuer) ended.set(id, reason);
    },
  };
}
