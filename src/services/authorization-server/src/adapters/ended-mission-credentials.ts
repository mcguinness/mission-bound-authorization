/**
 * @spec mission-base#gating (#2095): a refresh token or authorization code
 * whose Mission has ended is refused `invalid_grant` with `mission_error`
 * once its presenter passes the checks that precede the gate.
 *
 * "At refresh, it authenticates the client, confirms that the refresh token
 * belongs to the Mission's grant lineage and was issued to that client,
 * including any sender constraint the token carries, and, where refresh
 * tokens rotate, that the token has not been replaced, treating the
 * presentation of a replaced one as reuse. It then refuses with
 * `mission_error` a refresh under a Mission that has ended; then checks the
 * token's own expiry and revocation." At the first issuance through a code,
 * "when this gate would refuse a validated code, the authorization server
 * consumes the code" and refuses with the Mission's recorded reason.
 *
 * oidc-provider 9.10.0 checks a refresh token's expiry
 * (lib/actions/grants/refresh_token.js L67) and its Grant (L85) before any
 * Mission gate, and a code's Grant (lib/actions/grants/authorization_code.js
 * L69) before its PKCE and redirect checks. The record DELETE removes the
 * Grant, a refresh token's own expiry is its Mission's `expires_at`, and a
 * restart loses the provider store whole, so each of those answered a bare
 * `invalid_grant`.
 *
 * Two parts close it:
 *
 * - {@link EndedMissionCredentials.wrap}: the provider's refresh-token and
 *   code storage records each Mission-bound credential in the kernel's
 *   {@link CredentialAssociationStore} when the store saves it, and sets its
 *   spent bit when the store consumes it (a rotation's predecessor, a
 *   redeemed code).
 * - {@link EndedMissionCredentials.install}: the token endpoint's
 *   `refresh_token` and `authorization_code` handlers, wrapped. A
 *   presentation with no retained association, or whose Mission has not
 *   ended, goes to the original handler unchanged. Under an ended Mission
 *   the wrapper runs the presenter checks oidc-provider runs, with its own
 *   helpers, and any failure goes to the original handler, which refuses
 *   with its own bare error and keeps its own replay handling. No Mission
 *   member reaches a presenter that failed a check.
 *
 * The association, not the provider's memory, also decides reuse. A refresh
 * token rotation replaced, or a code already redeemed, keeps its spent bit
 * in the kernel whatever oidc-provider's memory adapter (an LRU of 1,000
 * entries per generation) still holds: load or a restart can remove the
 * credential, or its Grant alone, and the provider then answers `not found`
 * or `grant not found` before its own reuse check and revokes nothing. Under
 * a Mission that has not ended, a presentation of a spent credential is
 * reuse once its presenter passes the checks oidc-provider makes before its
 * own reuse check and that the association can answer (RFC 9700 Section
 * 4.14.2, RFC 6749 Section 4.1.2): the lineage is revoked as the provider
 * revokes it ({@link LineageReuse}), and the request is refused with the
 * provider's own bare `invalid_grant`. A presenter that fails a check goes
 * to the original handler and revokes nothing.
 */
import { errors, type Adapter, type AdapterPayload, type KoaContextWithOIDC } from "oidc-provider";
import type Provider from "oidc-provider";
import { checkAttestBinding } from "oidc-provider/lib/helpers/check_attest_binding.js";
import certificateThumbprint from "oidc-provider/lib/helpers/certificate_thumbprint.js";
import epochTime from "oidc-provider/lib/helpers/epoch_time.js";
import { checkDpopRequired, checkMtlsCert } from "oidc-provider/lib/helpers/grant_common.js";
import checkPKCE from "oidc-provider/lib/helpers/pkce.js";
import resolveResource from "oidc-provider/lib/helpers/resolve_resource.js";
import dpopValidate, { CHALLENGE_OK_WINDOW } from "oidc-provider/lib/helpers/validate_dpop.js";
import instance from "oidc-provider/lib/helpers/weak_cache.js";
import {
  type CredentialAssociation,
  type CredentialAssociationStore,
  type CredentialKind,
  credentialDigest,
} from "../kernel/credential-associations.js";

type GrantHandler = (ctx: KoaContextWithOIDC) => Promise<void>;

/**
 * Revoke the grant lineage `grantId` on reuse, as oidc-provider revokes it
 * on a replaced refresh token or a replayed code it still holds, or on an
 * RFC 7009 revocation of a refresh token it no longer holds: the Mission
 * ends `revoked` unless it has already ended, and the provider's Grant and
 * the lineage's tokens are removed where it holds them.
 */
export type LineageReuse = (grantId: string, ctx: KoaContextWithOIDC) => Promise<void>;

/**
 * The `error_description` of an RFC 7009 revocation the AS could not record,
 * answered 503 `temporarily_unavailable` (RFC 7009 Section 2.2.1, D1482).
 */
export const REVOCATION_UNRECORDED = "the revocation could not be recorded; retry it";

/**
 * The refusal of a credential under `grantId` whose Mission has ended: the
 * gate's `invalid_grant` carrying `mission_error`. Undefined when the grant
 * resolves no Mission, the Mission has not ended, or the refusal carries no
 * `mission_error`.
 */
export type EndedMissionRefusal = (grantId: string, ctx: KoaContextWithOIDC) => Error | undefined;

/** The client fields the presenter checks read. */
interface PresentingClient {
  clientId: string;
  clientAuthMethod?: string;
  tlsClientCertificateBoundAccessTokens?: boolean;
  redirectUris?: readonly string[];
}

type DpopProof = { thumbprint: string; jti: string };

const optionalString = <K extends string>(key: K, value: unknown): Partial<Record<K, string>> =>
  typeof value === "string" ? ({ [key]: value } as Record<K, string>) : {};

/** The association a saved credential's payload records. */
function association(kind: CredentialKind, payload: AdapterPayload, expiresIn: number): CredentialAssociation {
  const p = payload as Record<string, unknown>;
  return {
    kind,
    grantId: p.grantId as string,
    clientId: p.clientId as string,
    ...optionalString("jkt", p.jkt),
    ...optionalString("x5t#S256", p["x5t#S256"]),
    ...optionalString("attestationJkt", p.attestationJkt),
    exp: typeof p.exp === "number" ? p.exp : epochTime() + expiresIn,
    spent: p.consumed !== undefined && p.consumed !== null && p.consumed !== false,
    ...optionalString("redirectUri", p.redirectUri),
    ...optionalString("codeChallenge", p.codeChallenge),
    ...optionalString("codeChallengeMethod", p.codeChallengeMethod),
    ...optionalString("dpopJkt", p.dpopJkt),
    ...(kind === "authorization_code" ? { resourceIndicators: grantedResources(p.resource) } : {}),
  };
}

/**
 * A code's granted resource indicators, as oidc-provider reads them from its
 * `resource` (`resourceIndicators`, lib/models/base_token.js 9.10.0 L80-82).
 */
function grantedResources(resource: unknown): string[] {
  return (Array.isArray(resource) ? resource : [resource]).filter((r): r is string => typeof r === "string");
}

export class EndedMissionCredentials {
  /** The code storage below the approval fence, where an explicit consumption is made. */
  private codes?: Adapter;

  constructor(
    private readonly deps: {
      store: CredentialAssociationStore;
      /**
       * Whether `grantId` is bound to a committed Mission. A held approval
       * grant is not, until its approval commits: its code is recorded by
       * the approval fence ({@link recordReleasedCode}).
       */
      missionBound: (grantId: string) => boolean;
      /** The `Retry-After` seconds on a revocation the AS could not record (D1482). */
      retryAfterSeconds?: number;
    },
  ) {}

  /**
   * The provider's storage of `kind`, recording each credential it saves
   * under a Mission-bound grant and marking each one it consumes. Each
   * kernel write is made before the inner call, with nothing awaited between
   * them, so a rotation that installs a successor and consumes its
   * predecessor in one turn (refresh-rotation.ts) still does so without
   * yielding.
   */
  wrap(inner: Adapter, kind: CredentialKind): Adapter {
    const { store, missionBound } = this.deps;
    const recording: Adapter = {
      upsert: (id, payload, expiresIn) => {
        const grantId = (payload as { grantId?: unknown }).grantId;
        if (typeof grantId === "string" && typeof payload.clientId === "string" && missionBound(grantId)) {
          store.record(credentialDigest(id), association(kind, payload, expiresIn));
        }
        return inner.upsert(id, payload, expiresIn);
      },
      consume: (id) => {
        store.markSpent(credentialDigest(id));
        return inner.consume(id);
      },
      find: (id) => inner.find(id),
      findByUid: (uid) => inner.findByUid(uid),
      findByUserCode: (userCode) => inner.findByUserCode(userCode),
      // A revoked or destroyed credential stays recognized: the base refuses
      // one revoked when its Mission ended with that Mission's reason.
      destroy: (id) => inner.destroy(id),
      revokeByGrantId: (grantId) => inner.revokeByGrantId(grantId),
    };
    if (kind === "authorization_code") this.codes = recording;
    return recording;
  }

  /**
   * Record the code of a held approval grant whose Mission has committed,
   * before the approval fence releases it (approval-hold.ts). The fence
   * stages the code before the commit, when its grant is bound to no
   * Mission yet, so the store's own save records nothing for it.
   */
  recordReleasedCode(id: string, payload: AdapterPayload, expiresIn: number): void {
    this.deps.store.record(credentialDigest(id), association("authorization_code", payload, expiresIn));
  }

  /**
   * Wrap the token endpoint's `refresh_token` and `authorization_code`
   * handlers. Install after every other registration of those grant types,
   * since a registration replaces the handler.
   */
  install(provider: Provider, endedRefusal: EndedMissionRefusal, reuse: LineageReuse): void {
    const handlers = instance(provider).grantTypeHandlers;
    const refresh = handlers.get("refresh_token");
    if (refresh) handlers.set("refresh_token", (ctx) => this.refresh(ctx, refresh, endedRefusal, reuse));
    const code = handlers.get("authorization_code");
    if (code) handlers.set("authorization_code", (ctx) => this.code(ctx, code, endedRefusal, reuse));
  }

  /**
   * @spec mission-base#lifecycle (#2095; R5-T2, D1466, D1470): "the
   * authorization server MUST accept a lineage's refresh token for
   * revocation at a {{RFC7009}} endpoint it advertises". oidc-provider
   * revokes a refresh token only while its memory store holds it
   * (lib/actions/revocation.js 9.10.0); one that load evicted or a restart
   * lost is answered 200 and revokes nothing. Runs after the revocation
   * route. Where the route found no token, a presented value whose retained
   * association is a refresh token issued to the authenticated client
   * revokes that lineage as the provider revokes one it holds, a replaced
   * token included (the provider's store returns a consumed token too),
   * under the binding check the provider makes for an attested client.
   * Another confidential client presenting that token is refused
   * `invalid_request`, as the provider refuses it for a token it holds
   * (lib/helpers/defaults.js 9.10.0), so the answer does not depend on what
   * the provider's memory still holds (D1478 K3); a public client presenting
   * it keeps the route's 200, as the provider answers it. Every other
   * presentation keeps the route's 200: an unknown value, or a code, and it
   * changes nothing. A token past its own `exp` is past its
   * Mission's `expires_at`, and the lineage revocation keeps that Mission's
   * `expired`. A revocation the AS cannot record, its association
   * unreadable or the kernel's write failed, is answered 503
   * `temporarily_unavailable` with `Retry-After`, never as done (RFC 7009
   * Section 2.2.1, D1482): the client keeps the token and retries, and the
   * association, untouched, revokes the lineage then.
   */
  revocation(revoke: LineageReuse): (ctx: KoaContextWithOIDC, next: () => Promise<void>) => Promise<void> {
    return async (ctx, next) => {
      await next();
      // The two guards below are redundant under oidc-provider 9.10.0's
      // revocation action and retained (D1475): it answers 200 for a token
      // it found and declined only when the client differs or an attested
      // client's binding fails, and this fallback makes both checks itself.
      // A provider that declined a found token on other grounds would rely on
      // them.
      if (ctx.oidc?.route !== "revocation" || ctx.status !== 200) return;
      const found = ctx.oidc.entities as Record<string, unknown>;
      if (found.RefreshToken || found.AccessToken || found.ClientCredentials) return;
      const token = (ctx.oidc.params as { token?: unknown } | undefined)?.token;
      const client = ctx.oidc.client as unknown as PresentingClient | undefined;
      if (typeof token !== "string" || !token || !client) return;
      let held: ReturnType<CredentialAssociationStore["find"]>;
      try {
        held = this.deps.store.find(credentialDigest(token));
      } catch {
        this.unrecorded(ctx);
        return;
      }
      if (held?.kind !== "refresh_token") return;
      if (held.clientId !== client.clientId) {
        if (client.clientAuthMethod === "none") return;
        // Outside the route's error handler, so rendered as it renders the
        // provider's own refusal of a held token.
        const refused = new errors.InvalidRequest("client is not authorized to revoke the presented token");
        ctx.status = refused.statusCode;
        ctx.body = { error: refused.message, error_description: refused.error_description };
        return;
      }
      if (client.clientAuthMethod === "attest_jwt_client_auth") {
        try {
          await checkAttestBinding(ctx, held);
        } catch {
          return;
        }
      }
      try {
        await revoke(held.grantId, ctx);
      } catch {
        this.unrecorded(ctx);
      }
    };
  }

  /**
   * A revocation the AS cannot record, its association unreadable or the
   * kernel's write failed: 503 `temporarily_unavailable` with Retry-After
   * (RFC 7009 Section 2.2.1, D1482). Rendered here, outside the provider's
   * error handler and the middleware that stamps Retry-After on its responses.
   */
  private unrecorded(ctx: KoaContextWithOIDC): void {
    ctx.status = 503;
    ctx.body = { error: "temporarily_unavailable", error_description: REVOCATION_UNRECORDED };
    ctx.set("Retry-After", String(this.deps.retryAfterSeconds ?? 5));
  }

  private async refresh(
    ctx: KoaContextWithOIDC,
    original: GrantHandler,
    endedRefusal: EndedMissionRefusal,
    reuse: LineageReuse,
  ): Promise<void> {
    const value = (ctx.oidc.params as { refresh_token?: unknown } | undefined)?.refresh_token;
    const held = typeof value === "string" && value ? this.deps.store.find(credentialDigest(value)) : undefined;
    if (held?.kind !== "refresh_token") return original(ctx);
    const refusal = endedRefusal(held.grantId, ctx);
    if (!refusal) {
      if (!held.spent) return original(ctx);
      const proof = await this.refreshPresenter(ctx, held, true);
      if (proof === false) return original(ctx);
      await spendProof(ctx, proof);
      await reuse(held.grantId, ctx);
      throw new errors.InvalidGrant("refresh token already used");
    }
    const proof = await this.refreshPresenter(ctx, held, false);
    if (proof === false) return original(ctx);
    await spendProof(ctx, proof);
    // A refresh token is not consumed: presented again, it is refused again.
    throw refusal;
  }

  /**
   * oidc-provider's refresh presenter checks (refresh_token.js L54-119), in
   * its order: the client, the certificate and `x5t#S256`, DPoP where the
   * client requires it, `jkt`, the attestation key, then the replaced bit,
   * which is unset for the ended-Mission refusal and set for `reuse`. The
   * ended-Mission refusal omits the token's own expiry, which follows the
   * gate; reuse checks it after the client, where oidc-provider does, so an
   * expired replaced token revokes nothing. The association holds no scope,
   * account or Grant, so the provider's `scope`, account and Grant checks
   * are not made before reuse: a replaced token whose request names a scope
   * it lacks is reuse, where oidc-provider holding it would answer
   * `invalid_scope` first. The DPoP proof's replay check, which spends the proof, is made by
   * the caller once these pass. False when any fails; otherwise the
   * request's DPoP proof.
   */
  private async refreshPresenter(
    ctx: KoaContextWithOIDC,
    held: CredentialAssociation,
    reuse: boolean,
  ): Promise<DpopProof | undefined | false> {
    try {
      const { getCertificate } = instance(ctx.oidc.provider).configuration.features.mTLS;
      const client = ctx.oidc.client as unknown as PresentingClient;
      const dPoP = await dpopValidate(ctx);
      if (held.clientId !== client.clientId) return false;
      if (reuse && held.exp <= epochTime()) return false;
      let cert: unknown;
      if (client.tlsClientCertificateBoundAccessTokens || held["x5t#S256"]) {
        cert = getCertificate(ctx);
        if (!cert) return false;
      }
      checkDpopRequired(ctx, dPoP);
      if (held["x5t#S256"] && held["x5t#S256"] !== certificateThumbprint(cert)) return false;
      if (held.jkt && (!dPoP || held.jkt !== dPoP.thumbprint)) return false;
      if (client.clientAuthMethod === "attest_jwt_client_auth") await checkAttestBinding(ctx, held);
      if (held.spent !== reuse) return false;
      return dPoP;
    } catch {
      return false;
    }
  }

  private async code(
    ctx: KoaContextWithOIDC,
    original: GrantHandler,
    endedRefusal: EndedMissionRefusal,
    reuse: LineageReuse,
  ): Promise<void> {
    const value = (ctx.oidc.params as { code?: unknown } | undefined)?.code;
    const digest = typeof value === "string" && value ? credentialDigest(value) : undefined;
    const held = digest ? this.deps.store.find(digest) : undefined;
    if (!digest || held?.kind !== "authorization_code") return original(ctx);
    const refusal = endedRefusal(held.grantId, ctx);
    if (!refusal) {
      if (!held.spent) return original(ctx);
      if ((await this.codePresenter(ctx, held, true)) === false) return original(ctx);
      await reuse(held.grantId, ctx);
      throw new errors.InvalidGrant("authorization code already consumed");
    }
    const proof = await this.codePresenter(ctx, held, false);
    if (proof === false) return original(ctx);
    await spendProof(ctx, proof);
    await checkNamedResource(ctx, held);
    // The validated code is consumed: the durable bit first, which a
    // concurrent presentation loses, then the provider's copy where this
    // process still holds one.
    if (!this.deps.store.markSpent(digest)) throw new errors.InvalidGrant("authorization code already consumed");
    const stored = this.codes ? await this.codes.find(value as string) : undefined;
    if (stored && !stored.consumed) await this.codes?.consume(value as string);
    throw refusal;
  }

  /**
   * oidc-provider's code presenter checks (authorization_code.js L41-116), in
   * its order: the client, the code's own expiry (an expired code is not
   * otherwise valid), PKCE, the certificate, DPoP where the client requires
   * it, `redirect_uri`, the attestation key, the consumed bit, then
   * `dpop_jkt`. For `reuse` the consumed bit must be set, and the checks
   * stop there, where oidc-provider revokes a replayed code (L84-87). False
   * when any fails; otherwise the request's DPoP proof.
   */
  private async codePresenter(
    ctx: KoaContextWithOIDC,
    held: CredentialAssociation,
    reuse: boolean,
  ): Promise<DpopProof | undefined | false> {
    try {
      const { allowOmittingSingleRegisteredRedirectUri, features } = instance(ctx.oidc.provider).configuration;
      const client = ctx.oidc.client as unknown as PresentingClient;
      const params = ctx.oidc.params as { redirect_uri?: unknown; code_verifier?: unknown };
      let redirectUri = params.redirect_uri;
      if (allowOmittingSingleRegisteredRedirectUri && redirectUri === undefined && client.redirectUris?.length === 1) {
        redirectUri = client.redirectUris[0];
      }
      if (typeof redirectUri !== "string" || !redirectUri) return false;
      const dPoP = await dpopValidate(ctx);
      if (held.clientId !== client.clientId) return false;
      if (held.exp <= epochTime()) return false;
      checkPKCE(params.code_verifier, held.codeChallenge, held.codeChallengeMethod);
      checkMtlsCert(ctx, features.mTLS.getCertificate);
      checkDpopRequired(ctx, dPoP);
      if (held.redirectUri !== redirectUri) return false;
      if (client.clientAuthMethod === "attest_jwt_client_auth" && held.attestationJkt) await checkAttestBinding(ctx, held);
      if (held.spent !== reuse) return false;
      if (reuse) return dPoP;
      if (held.dpopJkt && (!dPoP || held.dpopJkt !== dPoP.thumbprint)) return false;
      return dPoP;
    } catch {
      return false;
    }
  }
}

/**
 * @spec mission-base#gating (#2095): before the gate, at the first issuance
 * through a code, the authorization server "checks the audiences the request
 * names". A `resource` the request names is resolved by oidc-provider's own
 * rule (lib/helpers/resolve_resource.js 9.10.0) against the code's granted
 * resource indicators: more than one value, or one the code was not granted,
 * is refused `invalid_target` with no Mission member, before the code is
 * consumed. A request that names no resource is not checked here.
 * oidc-provider makes the same check after its DPoP replay check, so it
 * follows {@link spendProof} here too.
 */
async function checkNamedResource(ctx: KoaContextWithOIDC, held: CredentialAssociation): Promise<void> {
  if (!(ctx.oidc.params as { resource?: unknown } | undefined)?.resource) return;
  const granted = held.resourceIndicators ?? [];
  const { features } = instance(ctx.oidc.provider).configuration;
  await resolveResource(ctx, { resource: granted, resourceIndicators: new Set(granted) }, features);
}

/**
 * The DPoP proof's replay check, where the provider does not allow replay:
 * oidc-provider's own (refresh_token.js L95-103, grant_common.js L96-107).
 * It is the last presenter check because it spends the proof, so nothing
 * goes to the original handler after it: a replayed proof is refused here,
 * as the original refuses it.
 */
async function spendProof(ctx: KoaContextWithOIDC, proof: DpopProof | undefined): Promise<void> {
  if (!proof || instance(ctx.oidc.provider).configuration.features.dPoP.allowReplay) return;
  // @types/oidc-provider declares no `unique` on the model; oidc-provider 9.10.0
  // defines it (lib/models/replay_detection.js).
  const replay = ctx.oidc.provider.ReplayDetection as unknown as {
    unique(iss: string, jti: string, exp: number): Promise<boolean>;
  };
  const unique = await replay.unique(
    (ctx.oidc.client as unknown as PresentingClient).clientId,
    proof.jti,
    epochTime() + CHALLENGE_OK_WINDOW,
  );
  if (!unique) throw new errors.InvalidGrant("DPoP proof JWT Replay detected");
}
