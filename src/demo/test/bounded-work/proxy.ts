// Test infrastructure, not a party: an HTTP proxy in front of one origin. It
// forwards every request, records it, and lets a test rewrite a chosen
// response to forge a failure case. It makes no Mission decision and claims no
// conformance.
import { Hono } from 'hono';
import { listen } from './transport.js';

// A request as it passed, with the status the client received.
export type Seen = {
  method: string;
  path: string;
  authorization: string | undefined;
  // Form fields, empty for another body.
  fields: Record<string, string>;
  body: string;
  status: number;
};
export type Reply = { status: number; headers: Headers; body: string };

// Rewrites a JSON response body.
export const json = (reply: Reply, edit: (body: Record<string, unknown>) => Record<string, unknown>): Reply => ({
  ...reply,
  body: JSON.stringify(edit(JSON.parse(reply.body || '{}'))),
});

export async function proxy(target: string) {
  const origin = new URL(target).origin;
  const app = new Hono();
  const log: Seen[] = [];
  const control = {
    // Returns the response to send instead, or undefined to pass it unchanged.
    rewrite: undefined as undefined | ((request: Seen, reply: Reply) => Reply | undefined),
  };
  let self = '';
  app.all('*', async (c) => {
    const url = new URL(c.req.url);
    const method = c.req.method;
    const body = method === 'GET' || method === 'HEAD' ? '' : await c.req.text();
    const headers = new Headers(c.req.raw.headers);
    for (const h of ['host', 'content-length', 'connection', 'keep-alive']) headers.delete(h);
    const r = await fetch(`${origin}${url.pathname}${url.search}`, {
      method,
      headers,
      ...(body ? { body } : {}),
      redirect: 'manual',
    });
    const out = new Headers(r.headers);
    for (const h of ['content-length', 'content-encoding', 'transfer-encoding', 'connection', 'keep-alive'])
      out.delete(h);
    let reply: Reply = { status: r.status, headers: out, body: await r.text() };
    // The client reaches every endpoint through this proxy: metadata URLs at the
    // target point here, and `issuer` keeps the target's identifier.
    if (url.pathname === '/.well-known/oauth-authorization-server' && r.ok)
      reply = json(reply, (m) =>
        Object.fromEntries(
          Object.entries(m).map(([k, v]) => [
            k,
            k !== 'issuer' && typeof v === 'string' && v.startsWith(origin) ? self + v.slice(origin.length) : v,
          ]),
        ),
      );
    const form = (headers.get('content-type') ?? '').startsWith('application/x-www-form-urlencoded');
    const seen: Seen = {
      method,
      path: url.pathname,
      authorization: headers.get('authorization') ?? undefined,
      fields: form ? Object.fromEntries(new URLSearchParams(body)) : {},
      body,
      status: reply.status,
    };
    reply = control.rewrite?.(seen, reply) ?? reply;
    seen.status = reply.status;
    log.push(seen);
    const empty = reply.status === 204 || reply.status === 304 || reply.body === '';
    return new Response(empty ? null : reply.body, { status: reply.status, headers: reply.headers });
  });
  const served = await listen(app);
  self = served.url;
  return { url: served.url, close: served.close, log, control };
}
