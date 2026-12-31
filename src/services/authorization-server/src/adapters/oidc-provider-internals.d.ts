/**
 * oidc-provider 9.10.0 (pinned exactly in package.json) ships no `exports`
 * map, so its grant modules are importable by path; @types/oidc-provider 9.5
 * does not declare them. This declares the one module the Deferred Mission
 * Approval wiring wraps (adapters/deferred-mission-approval.ts): the
 * authorization_code grant's handler and its parameter set, which the
 * provider's own initialization extends in place with `resource` and
 * `authorization_details`.
 */
declare module "oidc-provider/lib/actions/grants/authorization_code.js" {
  import type { KoaContextWithOIDC } from "oidc-provider";
  export const handler: (ctx: KoaContextWithOIDC) => Promise<void>;
  export const parameters: Set<string>;
  export const grantType: "authorization_code";
}

/**
 * @spec mission#approval-event (step 7) (#1863): the provider's in-memory
 * adapter, which the reference AS's `adapter` factory (approval-hold.ts)
 * keeps for every model and wraps for `AuthorizationCode`.
 */
declare module "oidc-provider/lib/adapters/memory_adapter.js" {
  import type { Adapter } from "oidc-provider";
  export default class MemoryAdapter implements Adapter {
    constructor(model: string);
    upsert: Adapter["upsert"];
    find: Adapter["find"];
    findByUserCode: Adapter["findByUserCode"];
    findByUid: Adapter["findByUid"];
    consume: Adapter["consume"];
    destroy: Adapter["destroy"];
    revokeByGrantId: Adapter["revokeByGrantId"];
  }
  /** Replace the process-global storage every instance shares (a test models a new process with an empty one). */
  export function setStorage(store: unknown): void;
}

/**
 * @spec mission-base#gating (#2095): the provider's private state, which
 * oidc-provider 9.10.0 keeps under the provider in this weak map
 * (lib/provider.js L88, `instance.set(this, this.#int)`). The token endpoint
 * reads `grantTypeHandlers` at each request (lib/actions/token.js L68-70),
 * so an entry replaced after construction serves every later request
 * (adapters/ended-mission-credentials.ts).
 */
declare module "oidc-provider/lib/helpers/weak_cache.js" {
  import type { KoaContextWithOIDC } from "oidc-provider";
  export interface ProviderInternals {
    grantTypeHandlers: Map<string, (ctx: KoaContextWithOIDC) => Promise<void>>;
    configuration: {
      allowOmittingSingleRegisteredRedirectUri: boolean;
      features: {
        mTLS: { getCertificate: (ctx: KoaContextWithOIDC) => unknown };
        dPoP: { allowReplay: boolean };
      };
    };
    /** Present when `features.dPoP.nonceSecret` is configured (lib/provider.js). */
    DPoPNonces?: { nextChallenge(): string; checkChallenge(challenge: string): boolean };
  }
  export default function instance(provider: unknown): ProviderInternals;
}

/** The DPoP proof the token request carries, validated once per request and cached. */
declare module "oidc-provider/lib/helpers/validate_dpop.js" {
  import type { KoaContextWithOIDC } from "oidc-provider";
  export const CHALLENGE_OK_WINDOW: number;
  export default function dpopValidate(
    ctx: KoaContextWithOIDC,
  ): Promise<{ thumbprint: string; jti: string; iat: number } | undefined>;
}

/** The presenter checks the code and refresh grants share. */
declare module "oidc-provider/lib/helpers/grant_common.js" {
  import type { KoaContextWithOIDC } from "oidc-provider";
  export function checkDpopRequired(ctx: KoaContextWithOIDC, dPoP: unknown): void;
  export function checkMtlsCert(ctx: KoaContextWithOIDC, getCertificate: (ctx: KoaContextWithOIDC) => unknown): unknown;
}

declare module "oidc-provider/lib/helpers/certificate_thumbprint.js" {
  export default function certificateThumbprint(cert: unknown): string;
}

declare module "oidc-provider/lib/helpers/pkce.js" {
  export default function checkPKCE(verifier: unknown, challenge: unknown, method: unknown): void;
}

declare module "oidc-provider/lib/helpers/check_attest_binding.js" {
  import type { KoaContextWithOIDC } from "oidc-provider";
  export function checkAttestBinding(ctx: KoaContextWithOIDC, model: { attestationJkt?: string | undefined }): Promise<void>;
}

/**
 * The token endpoint's resolution of the resource a token request names or
 * defaults to, against the model's granted `resourceIndicators`; it throws
 * `InvalidTarget` for more than one value or one outside them. `config` is
 * the provider's `features`.
 */
declare module "oidc-provider/lib/helpers/resolve_resource.js" {
  import type { KoaContextWithOIDC } from "oidc-provider";
  export default function resolveResource(
    ctx: KoaContextWithOIDC,
    model: { resource?: unknown; resourceIndicators: Set<unknown>; scopes?: Set<string> },
    config: unknown,
    scopes?: Set<string>,
  ): Promise<string | undefined>;
}

declare module "oidc-provider/lib/helpers/epoch_time.js" {
  export default function epochTime(date?: number): number;
}

/**
 * @spec mission-base#gating (#2095): oidc-provider's revocation of a grant
 * lineage on a replayed code or a replaced refresh token: every token of
 * `grantId`, then the Grant, emitting `grant.revoked` (lib/helpers/revoke.js
 * 9.10.0), which the reuse the AS detects from its credential associations
 * also runs (ended-mission-credentials.ts).
 */
declare module "oidc-provider/lib/helpers/revoke.js" {
  import type { KoaContextWithOIDC } from "oidc-provider";
  export default function revoke(ctx: KoaContextWithOIDC, grantId: string): Promise<void>;
}
