import { createHash } from 'node:crypto';
import { Hono } from 'hono';
import { calculateJwkThumbprint, createRemoteJWKSet, EmbeddedJWK, type JWTVerifyGetKey, jwtVerify } from 'jose';
import { listen } from './transport.js';

// A separate consumer. It knows only the trusted issuer, its keys (a JWKS URL,
// or one public key), the payment type, the selected association check, and
// its own resource metadata.
export async function payments(
  issuer: string,
  keys: CryptoKey | string,
  clock: () => number,
  mode: 'local' | 'introspect',
  schema: boolean,
  // Optional. `cache` turns on a bounded introspection cache: its reuse bound
  // in seconds, within the window. `introspection` names the endpoint to call,
  // the issuer's own by default, and `authorization` this resource's
  // credential there. `algorithms` lists the JWS algorithms accepted, EdDSA
  // and RS256 by default (RFC 9068 Section 2.1). `window` is the acceptance
  // window in seconds, at most and by default 300. `correction` is what the
  // deployment's clock synchronization adds to `clock` to reach the issuer's
  // time, 0 by default, and `uncertainty` bounds the error left after it, 0 by
  // default (this fixture's clock is the one the issuer reads), or null where
  // nothing bounds it. No positive expiry leeway: `tolerance` must be 0 or
  // absent (D1438).
  options: {
    cache?: number;
    introspection?: string;
    authorization?: string;
    algorithms?: string[];
    window?: number;
    correction?: number;
    uncertainty?: number | null;
    tolerance?: number;
    // The merchants the payment type admits.
    merchants?: string[];
  } = {},
) {
  const window = options.window ?? 300;
  const correction = options.correction ?? 0;
  const uncertainty = options.uncertainty === undefined ? 0 : options.uncertainty;
  const merchants = options.merchants ?? ['shop'];
  if (!Number.isSafeInteger(window) || window <= 0 || window > 300) throw Error('window');
  if ((options.tolerance ?? 0) !== 0) throw Error('tolerance: no positive expiry leeway (D1438)');
  if (!Number.isSafeInteger(correction)) throw Error('correction');
  if (uncertainty !== null && (!Number.isSafeInteger(uncertainty) || uncertainty < 0)) throw Error('uncertainty');
  // The issuer's time as this resource knows it.
  const now = () => clock() + correction;
  // Whether issuer time `instant` may have been reached. The uncertainty only
  // ever brings a refusal earlier, and where nothing bounds it every instant
  // may have been reached: the resource refuses.
  const reached = (instant: number) => uncertainty === null || now() + uncertainty >= instant;
  const key: JWTVerifyGetKey = typeof keys === 'string' ? createRemoteJWKSet(new URL(keys)) : async () => keys;
  const app = new Hono();
  const resource = await listen(app);
  // Missions whose ending the issuer reported: over an authenticated channel,
  // or in an introspection response. Ending is final.
  const ended = new Set<string>();
  // The latest state the issuer reported for each Mission in an introspection
  // response, with the instant it observed it. Any state other than `active`,
  // recognized or not, permits no reliance until a later observation reports
  // `active`.
  const learned = new Map<string, { state: string; observed: number }>();
  function learn(claims: Record<string, unknown>, observed: number) {
    const m = claims.mission as { issuer?: unknown; id?: unknown; state?: unknown } | undefined;
    if (!m || m.issuer !== issuer || typeof m.id !== 'string') return;
    // An active token shows an active Mission when no state is disclosed.
    const state = typeof m.state === 'string' ? m.state : claims.active === true ? 'active' : undefined;
    if (state === 'terminated') ended.add(m.id);
    else if (state !== undefined && observed >= (learned.get(m.id)?.observed ?? -Infinity))
      learned.set(m.id, { state, observed });
  }
  const metadata = '/.well-known/oauth-protected-resource';
  app.get(metadata, (c) =>
    c.json({ resource: resource.url, mission_required: true, authorization_servers: [issuer] }),
  );
  // Active introspection responses kept by token, with the instant the AS
  // observed the state. Empty unless `cache` is set.
  const cached = new Map<string, { claims: Record<string, unknown>; observed: number }>();
  async function introspect(token: string) {
    // The cache bound never exceeds the acceptance window: no response older
    // than the window establishes the Mission's state (Stage 3 W1a review).
    const bound = options.cache === undefined ? undefined : Math.min(options.cache, window);
    const hit = bound === undefined ? undefined : cached.get(token);
    // A hit keeps the age the response already had: it never resets it.
    if (hit && !reached(hit.observed + bound!)) return hit.claims;
    const sent = now();
    const r = await fetch(options.introspection ?? `${issuer}/introspect`, {
      method: 'POST',
      headers: {
        authorization: options.authorization ?? `Basic ${Buffer.from('rs:test').toString('base64')}`,
      },
      body: new URLSearchParams({ token }),
    });
    if (!r.ok) return null;
    const claims = await r.json();
    cached.delete(token);
    // The AS observed no later than its Date, and no later than this request's
    // sending less any Age an intermediate cache added (RFC 9111 Section 4.2.3).
    // An age it cannot bound establishes nothing.
    const date = Date.parse(r.headers.get('date') ?? '') / 1000;
    const age = Number(r.headers.get('age') ?? 0);
    if (!Number.isSafeInteger(age) || age < 0) return null;
    const observed = Math.min(Number.isFinite(date) ? date : Infinity, sent - age);
    // A response whose age already reaches the bound, the cache's or else the
    // window, establishes nothing.
    if (reached(observed + (bound ?? window))) return null;
    learn(claims, observed);
    // Only a response that shows the Mission active is kept.
    const shown = (claims.mission as { state?: unknown } | undefined)?.state;
    if (bound !== undefined && claims.active === true && (shown ?? 'active') === 'active')
      cached.set(token, { claims, observed });
    return claims;
  }
  // Local validation accepts a JWT until its `exp` on the issuer's time as
  // this resource knows it, with no leeway past `exp`: clock uncertainty only
  // brings the refusal earlier, and a resource that cannot bound it refuses
  // (D1438). A token whose lifetime exceeds the window is refused. Null when
  // the token fails.
  async function verify(token: string) {
    const { payload } = await jwtVerify(token, key, {
      algorithms: options.algorithms ?? ['EdDSA', 'RS256'],
      issuer,
      audience: resource.url,
      typ: 'at+jwt',
      requiredClaims: ['exp', 'iat', 'client_id', 'sub', 'jti'],
      // No clock allowance: `exp` and `nbf` are checked at corrected time.
      currentDate: new Date(now() * 1000),
    });
    const { exp, iat, nbf } = payload;
    if (!Number.isSafeInteger(exp) || !Number.isSafeInteger(iat)) return null;
    const lifetime = exp! - iat!;
    if (lifetime <= 0 || lifetime > window) return null;
    if (reached(exp!)) return null;
    // Not before `nbf` (RFC 7519 Section 4.1.5): the uncertainty only ever
    // delays acceptance, and where nothing bounds it the token is refused.
    if (nbf !== undefined && (!Number.isSafeInteger(nbf) || uncertainty === null || now() - uncertainty < nbf)) return null;
    return payload;
  }
  // Validates the token itself or by introspection; null when it fails.
  async function validate(token: string) {
    try {
      return mode === 'local' ? await verify(token) : await introspect(token);
    } catch {
      return null;
    }
  }
  // DPoP proofs seen (RFC 9449 Section 11.1).
  const proofs = new Set<string>();
  // The thumbprint of the key that signed a valid DPoP proof for this request
  // and this token (RFC 9449 Section 4.3), or undefined.
  async function holder(proof: string | undefined, token: string) {
    if (!proof) return undefined;
    try {
      const { payload, protectedHeader } = await jwtVerify(proof, EmbeddedJWK, {
        typ: 'dpop+jwt',
        algorithms: ['ES256', 'EdDSA'],
        currentDate: new Date(now() * 1000),
      });
      const { htm, htu, iat, jti, ath } = payload;
      if (
        htm !== 'POST' ||
        htu !== `${resource.url}/pay` ||
        typeof iat !== 'number' ||
        Math.abs(iat - now()) > 60 ||
        typeof jti !== 'string' ||
        proofs.has(jti) ||
        ath !== createHash('sha256').update(token).digest('base64url') ||
        !protectedHeader.jwk
      )
        return undefined;
      proofs.add(jti);
      return await calculateJwkThumbprint(protectedHeader.jwk);
    } catch {
      return undefined;
    }
  }
  app.post('/pay', async (c) => {
    const [, scheme = 'Bearer', token] = /^(Bearer|DPoP) (\S+)$/.exec(c.req.header('authorization') ?? '') ?? [];
    // Every challenge names this resource's metadata (RFC 9728 Section 5.1),
    // under the scheme the request used.
    const deny = (status: 401 | 403, ...attributes: string[]) => {
      const location = `resource_metadata="${resource.url}${metadata}"`;
      c.header('WWW-Authenticate', `${scheme} ${[...attributes, location].join(', ')}`);
      return c.body(null, status);
    };
    const invalid = 'error="invalid_token"';
    // RFC 6750 Section 3.1 error codes and `mission_denial` only. The client
    // learns why a Mission ended, or that it is refused, from the issuer.
    // No credentials: a challenge without an error code.
    if (!token) return deny(401);
    const claims = await validate(token);
    // Local validation has already applied the window to `exp`.
    if (
      !claims ||
      claims.iss !== issuer ||
      claims.aud !== resource.url ||
      !Number.isInteger(claims.exp) ||
      (mode === 'introspect' && (reached(claims.exp) || claims.active !== true))
    )
      return deny(401, invalid);
    // The sender constraint (RFC 9449 Section 7): a token bound to a key needs
    // the DPoP scheme and a proof by that key, and an unbound token the Bearer
    // scheme. Only a token validated this far, addressed here and presented by
    // its holder, gets a Mission attribute.
    const jkt = (claims.cnf as { jkt?: unknown } | undefined)?.jkt;
    if (
      jkt !== undefined
        ? scheme !== 'DPoP' || (await holder(c.req.header('dpop'), token)) !== jkt
        : scheme !== 'Bearer'
    )
      return deny(401, invalid);
    const ref = claims.mission;
    if (!ref) return deny(401, invalid, 'mission_denial="mission_required"');
    if (ref.issuer !== issuer || typeof ref.id !== 'string' || !ref.id) return deny(401, invalid);
    // A Mission that ended, or that the issuer last reported in any state other
    // than active, takes precedence over every other refusal.
    if (
      ended.has(ref.id) ||
      (ref.state !== undefined && ref.state !== 'active') ||
      (learned.get(ref.id)?.state ?? 'active') !== 'active'
    )
      return deny(401, invalid);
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
      !merchants.includes(e.merchant) ||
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
