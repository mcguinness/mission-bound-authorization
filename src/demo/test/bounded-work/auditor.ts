// An auditor: a party that checks a Mission-bound access token after the fact.
// It verifies the token's signature with the issuer's published keys, as
// evidence of what the issuer once granted, and names the Mission from the
// token's `mission` claim. The signature says nothing about the Mission now:
// the auditor learns the current state only from a separate query to the
// issuer's Mission Record endpoint, and reports the Mission active only when
// that query says so. It shares no code with the fixture authority, the
// resource or the client.
import { compactVerify, createRemoteJWKSet } from 'jose';

export type Finding = {
  // The signature verified with the issuer's keys and the token names its issuer.
  verified: boolean;
  // The Mission the token names, from `mission.id`.
  mission?: string;
  // The Mission's current state as the record query reports it, or
  // 'unknown' when the query does not answer.
  state?: string;
  // True only when the record query reports the Mission active.
  active: boolean;
};

export function auditor(options: {
  issuer: string;
  // The issuer's JWKS URL.
  jwks: string;
  // The Mission Record endpoint, and a credential that permits reading it.
  records: string;
  authorization: string;
  algorithms?: string[];
}) {
  const keys = createRemoteJWKSet(new URL(options.jwks));
  const algorithms = options.algorithms ?? ['EdDSA', 'RS256'];
  // The token's expiry is not checked: an audit reads a historical record.
  async function verify(token: string) {
    try {
      const { payload, protectedHeader } = await compactVerify(token, keys, { algorithms });
      if (protectedHeader.typ !== 'at+jwt') return null;
      const claims = JSON.parse(new TextDecoder().decode(payload));
      const m = claims?.mission;
      if (claims?.iss !== options.issuer || m?.issuer !== options.issuer || typeof m?.id !== 'string') return null;
      return m.id as string;
    } catch {
      return null;
    }
  }
  async function current(id: string) {
    try {
      const r = await fetch(`${options.records}/${encodeURIComponent(id)}`, {
        headers: { authorization: options.authorization, accept: 'application/json' },
      });
      if (r.status !== 200) return 'unknown';
      const record = await r.json();
      return record?.id === id && typeof record.state === 'string' ? (record.state as string) : 'unknown';
    } catch {
      return 'unknown';
    }
  }
  return async function audit(token: string): Promise<Finding> {
    const mission = await verify(token);
    if (mission === null) return { verified: false, active: false };
    const state = await current(mission);
    return { verified: true, mission, state, active: state === 'active' };
  };
}
