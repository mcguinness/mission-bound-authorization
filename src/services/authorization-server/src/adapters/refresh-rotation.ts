import { AsyncLocalStorage } from "node:async_hooks";
import { type Adapter, type AdapterPayload, errors } from "oidc-provider";

/**
 * @spec mission-base#gating (#2095): a presentation of the current refresh
 * token while another request rotates it. The token is not judged, so the
 * refusal is transient: 503 `temporarily_unavailable` (the provider stamps
 * `Retry-After`), never `invalid_grant`, which a client reads as a dead
 * lineage. Only a replaced token is reuse.
 */
function rotationInProgress(): errors.OIDCProviderError {
  const err = new errors.TemporarilyUnavailable("refresh already in progress");
  err.status = 503;
  err.statusCode = 503;
  err.expose = true;
  return err;
}

type Rotation = {
  enabled?: boolean;
  presented?: string;
  replacement?: { id: string; payload: AdapterPayload; until: number };
};

/**
 * @spec status#mission-lifecycle-endpoint
 * oidc-provider 9.10.0 calls consume and upsert before the access-token
 * issuance gate. Keep both provisional for a rotating Mission refresh.
 * The gate orders issuance with suspension. Only its winning response
 * publishes the successor. The outermost release fence still checks for
 * an intervening termination after the asynchronous adapter work.
 *
 * This adapter is for the reference provider's single-process MemoryAdapter.
 * A shared store needs a transactional conditional rotation at that store.
 */
export class RefreshRotations {
  private readonly request = new AsyncLocalStorage<Rotation>();
  private readonly reserved = new Set<string>();
  private inner?: Adapter;

  enable(): void {
    const rotation = this.request.getStore();
    if (!rotation) throw new Error("Mission refresh outside the provider request");
    rotation.enabled = true;
  }

  wrap(inner: Adapter): Adapter {
    this.inner = inner;
    return {
      find: (id) => inner.find(id),
      findByUid: (uid) => inner.findByUid(uid),
      findByUserCode: (code) => inner.findByUserCode(code),
      revokeByGrantId: (grant) => inner.revokeByGrantId(grant),
      destroy: (id) => inner.destroy(id),
      consume: async (id) => {
        const rotation = this.request.getStore();
        if (!rotation?.enabled) return inner.consume(id);
        if (rotation.presented) throw new errors.InvalidGrant("refresh already in progress");
        if (this.reserved.has(id)) throw rotationInProgress();
        this.reserved.add(id);
        rotation.presented = id;
        const current = await inner.find(id);
        if (!current || current.consumed) throw new errors.InvalidGrant("refresh no longer current");
      },
      upsert: async (id, payload, seconds) => {
        const rotation = this.request.getStore();
        if (!rotation?.presented) return inner.upsert(id, payload, seconds);
        if (rotation.replacement || rotation.presented === id) throw new errors.InvalidGrant("invalid rotation");
        rotation.replacement = { id, payload, until: Date.now() + seconds * 1000 };
      },
    };
  }

  // A false result is a lost or expired rotation after the provider
  // returned success. The caller replaces that whole response.
  async run(next: () => Promise<unknown>, successful: () => boolean): Promise<boolean> {
    const rotation: Rotation = {};
    try {
      await this.request.run(rotation, next);
      const id = rotation.presented;
      if (!id || !successful()) return true;
      const store = this.inner;
      const replacement = rotation.replacement;
      if (!store || !replacement) return false;
      const current = await store.find(id);
      const ttl = Math.ceil((replacement.until - Date.now()) / 1000);
      if (!current || current.consumed || current.grantId !== replacement.payload.grantId || ttl < 1) {
        return false;
      }
      // MemoryAdapter mutates synchronously on each call. Do not yield
      // between installing the new value and marking the previous one used.
      await Promise.all([store.upsert(replacement.id, replacement.payload, ttl), store.consume(id)]);
      return true;
    } finally {
      if (rotation.presented) this.reserved.delete(rotation.presented);
    }
  }
}
