/**
 * @spec mission-base#gating (#2095): the retained association of each
 * Mission-bound refresh token and authorization code with its grant. "So a
 * refresh token whose Mission has ended is refused with `mission_error`
 * when it has not been replaced and the authorization server still
 * recognizes it, including one it revoked when the Mission ended; a
 * replaced one is refused as replay, with neither member." A first issuance
 * through a validated code under an ended Mission is refused the same way.
 *
 * The provider's own storage cannot answer either case: the record DELETE
 * removes the provider Grant as cleanup, and a restart loses the provider
 * store whole. This store keeps what the token endpoint needs to recognize
 * the credential and check its presenter after those events, and after the
 * refresh token's own expiry, which is its Mission's `expires_at`.
 *
 * - Key: the SHA-256 digest (base64url) of the credential's provider id, the
 *   opaque value the client presents. The value itself is never stored.
 * - Contents: the kind, the provider grant id, the client id, the sender
 *   bindings (`jkt`, `x5t#S256`, the attestation key), the credential's own
 *   `exp`, a durable spent bit (a refresh token replaced, a code consumed),
 *   and for a code its `redirect_uri`, PKCE challenge, `dpop_jkt` and the
 *   resource indicators it was granted. The Mission is resolved from the
 *   grant id when the credential is presented, so a held approval's code
 *   resolves once its approval commits.
 * - Durability: the table is on the kernel database, so a row is as durable
 *   as the kernel store: the file-backed opt-in survives a restart, and the
 *   in-memory default does not.
 * - Retention: a row is kept until the credential's `exp` plus the
 *   deployment's declared post-expiry audit retention (the one declaration
 *   the tombstones, the activation policy snapshots and the join evidence
 *   compose; 90 days by default). `retain_until` is fixed when the row is
 *   written. Nothing deletes a row on the credential's revocation, its
 *   grant's revocation or its Mission's end. Rows past their horizon are
 *   deleted a few at a time on each write and all at once when the store
 *   opens; {@link CredentialAssociationStore.prune} deletes them on demand.
 */

import { createHash } from "node:crypto";
import type { Database } from "@mission/store";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS mission_credential_associations (
  digest TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  jkt TEXT,
  x5t_s256 TEXT,
  attestation_jkt TEXT,
  exp INTEGER NOT NULL,
  spent INTEGER NOT NULL,
  redirect_uri TEXT,
  code_challenge TEXT,
  code_challenge_method TEXT,
  dpop_jkt TEXT,
  resource_indicators TEXT,
  retain_until INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS mission_credential_associations_retain_until
  ON mission_credential_associations (retain_until);
`;

/** How many past-horizon rows one write deletes. */
const PRUNE_ON_WRITE = 16;

/** The credentials this store associates. */
export type CredentialKind = "refresh_token" | "authorization_code";

/** One retained association. */
export interface CredentialAssociation {
  kind: CredentialKind;
  grantId: string;
  clientId: string;
  jkt?: string;
  "x5t#S256"?: string;
  attestationJkt?: string;
  /** The credential's own expiry, epoch seconds. */
  exp: number;
  /** A refresh token replaced by rotation, or a code consumed. */
  spent: boolean;
  redirectUri?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  dpopJkt?: string;
  /** A code's granted resource indicators (oidc-provider's `resource`), possibly none. */
  resourceIndicators?: string[];
}

/** The digest a credential is keyed by: SHA-256 of its presented value, base64url. */
export function credentialDigest(value: string): string {
  return createHash("sha256").update(value).digest("base64url");
}

type Row = {
  kind: string;
  grant_id: string;
  client_id: string;
  jkt: string | null;
  x5t_s256: string | null;
  attestation_jkt: string | null;
  exp: number;
  spent: number;
  redirect_uri: string | null;
  code_challenge: string | null;
  code_challenge_method: string | null;
  dpop_jkt: string | null;
  resource_indicators: string | null;
};

const optional = <K extends string>(key: K, value: string | null): Partial<Record<K, string>> =>
  value === null ? {} : ({ [key]: value } as Record<K, string>);

export class CredentialAssociationStore {
  constructor(
    private readonly db: Database,
    private readonly opts: { now: () => Date; auditRetentionSeconds: number },
  ) {
    if (!Number.isFinite(opts.auditRetentionSeconds) || opts.auditRetentionSeconds < 0) {
      throw new Error("credential association audit retention must be a non-negative number of seconds");
    }
    this.db.exec(SCHEMA);
    this.prune();
  }

  /**
   * Record the association of the credential whose digest is `digest`. A
   * second write of the same credential replaces its contents and keeps a
   * spent bit already set.
   */
  record(digest: string, association: CredentialAssociation): void {
    const retainUntil = (association.exp + this.opts.auditRetentionSeconds) * 1000;
    this.db
      .prepare(
        `INSERT INTO mission_credential_associations
           (digest, kind, grant_id, client_id, jkt, x5t_s256, attestation_jkt, exp, spent,
            redirect_uri, code_challenge, code_challenge_method, dpop_jkt, resource_indicators, retain_until)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (digest) DO UPDATE SET
           kind = excluded.kind, grant_id = excluded.grant_id, client_id = excluded.client_id,
           jkt = excluded.jkt, x5t_s256 = excluded.x5t_s256, attestation_jkt = excluded.attestation_jkt,
           exp = excluded.exp, spent = MAX(spent, excluded.spent),
           redirect_uri = excluded.redirect_uri, code_challenge = excluded.code_challenge,
           code_challenge_method = excluded.code_challenge_method, dpop_jkt = excluded.dpop_jkt,
           resource_indicators = excluded.resource_indicators, retain_until = excluded.retain_until`,
      )
      .run(
        digest,
        association.kind,
        association.grantId,
        association.clientId,
        association.jkt ?? null,
        association["x5t#S256"] ?? null,
        association.attestationJkt ?? null,
        association.exp,
        association.spent ? 1 : 0,
        association.redirectUri ?? null,
        association.codeChallenge ?? null,
        association.codeChallengeMethod ?? null,
        association.dpopJkt ?? null,
        association.resourceIndicators ? JSON.stringify(association.resourceIndicators) : null,
        retainUntil,
      );
    this.prune(this.opts.now(), PRUNE_ON_WRITE);
  }

  /** The association of the credential whose digest is `digest`, if retained. */
  find(digest: string): CredentialAssociation | undefined {
    const row = this.db.prepare("SELECT * FROM mission_credential_associations WHERE digest = ?").get(digest) as
      | Row
      | undefined;
    if (!row) return undefined;
    return {
      kind: row.kind as CredentialKind,
      grantId: row.grant_id,
      clientId: row.client_id,
      ...optional("jkt", row.jkt),
      ...optional("x5t#S256", row.x5t_s256),
      ...optional("attestationJkt", row.attestation_jkt),
      exp: row.exp,
      spent: row.spent === 1,
      ...optional("redirectUri", row.redirect_uri),
      ...optional("codeChallenge", row.code_challenge),
      ...optional("codeChallengeMethod", row.code_challenge_method),
      ...optional("dpopJkt", row.dpop_jkt),
      ...(row.resource_indicators === null ? {} : { resourceIndicators: JSON.parse(row.resource_indicators) as string[] }),
    };
  }

  /**
   * Set the spent bit of a retained credential. True only for the call that
   * set it: false when the bit was already set or no row is retained.
   */
  markSpent(digest: string): boolean {
    return (
      this.db.prepare("UPDATE mission_credential_associations SET spent = 1 WHERE digest = ? AND spent = 0").run(digest)
        .changes === 1
    );
  }

  /**
   * Delete rows whose horizon has passed at `now`: every one, or at most
   * `limit`. Returns how many. A row inside its horizon is never deleted.
   */
  prune(now: Date = this.opts.now(), limit?: number): number {
    const at = now.getTime();
    if (limit === undefined) {
      return this.db.prepare("DELETE FROM mission_credential_associations WHERE retain_until < ?").run(at).changes;
    }
    return this.db
      .prepare(
        `DELETE FROM mission_credential_associations WHERE digest IN
           (SELECT digest FROM mission_credential_associations WHERE retain_until < ? ORDER BY retain_until LIMIT ?)`,
      )
      .run(at, limit).changes;
  }
}
