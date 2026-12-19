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
  // Optional. `cache` turns on a bounded introspection cache: its reuse bound
  // in seconds, at most the 60-second window. `introspection` names the
  // endpoint to call, the issuer's own by default.
  options: { cache?: number; introspection?: string } = {},
) {
  const app = new Hono();
  const resource = await listen(app);
  // Missions whose ending the issuer reported over an authenticated channel.
  const ended = new Set<string>();
  const metadata = '/.well-known/oauth-protected-resource';
  app.get(metadata, (c) =>
    c.json({ resource: resource.url, mission_required: true, authorization_servers: [issuer] }),
  );
  // Active introspection responses kept by token, with the instant the AS
  // observed the state. Empty unless `cache` is set.
  const cached = new Map<string, { claims: Record<string, unknown>; observed: number }>();
  async function introspect(token: string) {
    const bound = options.cache;
    const hit = bound === undefined ? undefined : cached.get(token);
    // A hit keeps the age the response already had: it never resets it.
    if (hit && clock() - hit.observed < bound!) return hit.claims;
    const sent = clock();
    const r = await fetch(options.introspection ?? `${issuer}/introspect`, {
      method: 'POST',
      headers: { authorization: `Basic ${Buffer.from('rs:test').toString('base64')}` },
      body: new URLSearchParams({ token }),
    });
    if (!r.ok) return null;
    const claims = await r.json();
    if (bound === undefined) return claims;
    cached.delete(token);
    // The AS observed no later than its Date, and no later than this request's
    // sending less any Age an intermediate cache added (RFC 9111 Section 4.2.3).
    const date = Date.parse(r.headers.get('date') ?? '') / 1000;
    const age = Number(r.headers.get('age') ?? 0);
    if (!Number.isSafeInteger(age) || age < 0) return null;
    const observed = Math.min(Number.isFinite(date) ? date : Infinity, sent - age);
    // A response whose age already reaches the bound establishes nothing.
    if (clock() - observed >= bound) return null;
    if (claims.active === true) cached.set(token, { claims, observed });
    return claims;
  }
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
        : await introspect(token);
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
    // RFC 6750 Section 3.1 error codes and `mission_denial` only. The client
    // learns why a Mission ended, or that it is refused, from the issuer.
    // No credentials: a challenge without an error code.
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
    if (ended.has(ref.id)) return deny(401, invalid);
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
    notify: (iss: string, id: string) => {
      if (iss === issuer) ended.add(id);
    },
  };
}
