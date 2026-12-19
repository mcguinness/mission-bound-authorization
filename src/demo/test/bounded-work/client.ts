// The independent Mission client. It knows the authorization server through
// its metadata and the HTTP contract, the resource through its URL, and its own
// credentials. It imports no authorization server, resource or reference code:
// `scripts/test-family-manifest.mjs` holds it to the servers' shared imports.
// The approval channel at `/authorize`, where a test user decides, is not part
// of the client, and neither are the requests a test forges to probe a server.
import { createHash } from 'node:crypto';

export const access = 'urn:ietf:params:oauth:token-type:access_token';
export const exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const digest = (text: string) => createHash('sha256').update(text).digest('base64url');
export const basic = (who: string, secret = 'test') =>
  `Basic ${Buffer.from(`${who}:${secret}`).toString('base64')}`;
// RFC 8414 metadata as the client read it.
// biome-ignore lint/suspicious/noExplicitAny: members are read as the server sent them
export type Metadata = Record<string, any>;

// One HTTP exchange: the JSON body, if any, with the status.
export async function wire(
  url: string,
  authorization: string,
  fields?: Record<string, string>,
  method = fields ? 'POST' : 'GET',
) {
  const res = await fetch(url, {
    headers: { authorization },
    method,
    body: fields ? new URLSearchParams(fields) : undefined,
  });
  const text = await res.text();
  return { status: res.status, ...(text ? JSON.parse(text) : {}) };
}

export const discover = (issuer: string): Promise<Metadata> =>
  fetch(`${issuer}/.well-known/oauth-authorization-server`).then((r) => r.json());

// The client's check before it sends a Mission request: `mission_supported`
// for a request using only the base's members, and a profile's own member for
// a request under that profile: the Binding Profile's, or the member of the
// external schema profile this fixture models.
export const declares = (meta: Record<string, unknown>, request: 'base' | 'profile' | 'schema') =>
  meta[
    request === 'profile'
      ? 'mission_binding_profile_supported'
      : request === 'schema'
        ? 'example_schema_profile_supported'
        : 'mission_supported'
  ] === true;

// The client's requests to the authorization server, under its own client
// authentication and for one resource.
export function client(meta: Metadata, resource: string, authorization: string) {
  const token = (fields: Record<string, string>) =>
    wire(meta.token_endpoint, authorization, { resource, ...fields });
  return {
    token,
    // A pushed authorization request (RFC 9126).
    push: (fields: Record<string, string>) =>
      wire(meta.pushed_authorization_request_endpoint, authorization, fields),
    redeem: (code: string, code_verifier: string) =>
      token({ grant_type: 'authorization_code', code, code_verifier }),
    refresh: (refresh_token: string) => token({ grant_type: 'refresh_token', refresh_token }),
    // Token Exchange (RFC 8693) of an access token for narrower entries.
    exchange: (subject_token: string, authorization_details: string) =>
      token({
        grant_type: exchange,
        subject_token_type: access,
        subject_token,
        authorization_details,
      }),
    // RFC 7009.
    revoke: (value: string) => wire(meta.revocation_endpoint, authorization, { token: value }),
  };
}

// The Mission Record endpoint, with an endpoint access token.
export const record = (meta: Metadata, authorization: string, id: string) =>
  wire(`${meta.mission_record_endpoint}/${id}`, authorization);
export const end = (meta: Metadata, authorization: string, id: string) =>
  wire(`${meta.mission_record_endpoint}/${id}`, authorization, undefined, 'DELETE');
// An endpoint access token by client credentials: the endpoint URL as audience
// and a scope naming the operation.
export const credential = (meta: Metadata, authorization: string, scope: string) =>
  wire(meta.token_endpoint, authorization, {
    grant_type: 'client_credentials',
    resource: meta.mission_record_endpoint,
    scope,
  });

// A payment at the resource.
export const pay = (
  resource: string,
  token: string,
  amount: number,
  work_id?: string,
  extra = {},
) =>
  fetch(`${resource}/pay`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ amount, currency: 'USD', merchant: 'shop', work_id, ...extra }),
  });

// The client's check before it uses a first token response for the work:
// the Mission it requested, and under the profile the Intent and Subject.
// The expectation comes from the authenticated task, independently of the
// response. Only explicit account selection permits an unknown sub.
export type Expectation =
  | { kind: 'known'; account: { iss: string; sub: string } | undefined }
  | { kind: 'approver-selects' };
export function accept(
  t: Record<string, unknown>,
  confirmation: { profile: boolean; issuer: string; intentHash: string },
  expected: Expectation,
) {
  const { profile, issuer, intentHash } = confirmation;
  if (typeof t.mission_id !== 'string' || !t.mission_id) throw Error('no Mission');
  const subject = t.mission_subject as { iss?: unknown; sub?: unknown } | undefined;
  if (
    profile &&
    (t.mission_intent_hash !== intentHash || subject?.iss !== issuer ||
      typeof subject.sub !== 'string' || !subject.sub ||
      (expected.kind === 'known' && (!expected.account ||
        subject.iss !== expected.account.iss || subject.sub !== expected.account.sub)))
  )
    throw Error('unconfirmed');
  return t;
}

// The external client's check before it uses a first token response: the
// approval interaction confirms this issuer, the digest of the signed input the
// client sent and the Mission that the token response names.
export const confirmed = (
  confirmation: Record<string, unknown>,
  t: Record<string, unknown>,
  issuer: string,
  input: string,
) =>
  confirmation.issuer === issuer &&
  confirmation.input === input &&
  typeof confirmation.id === 'string' &&
  confirmation.id === t.mission_id;
