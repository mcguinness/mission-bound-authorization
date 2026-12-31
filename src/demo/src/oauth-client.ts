/**
 * A reusable OAuth client that drives REAL mission issuance against a running
 * authorization server: PAR -> authorize -> independently resolved approval ->
 * token, with DPoP sender-constraint, private_key_jwt client authentication,
 * PKCE, and the mandatory dpop-nonce retry. Ported faithfully from the
 * canonical tracer.test.ts so the exhibit prints the same artifacts the tests
 * prove. Returns the real access_token and id_token plus the DPoP key material
 * (so the caller can build resource-side proofs that match cnf.jkt).
 */

import { createHash } from "node:crypto";
import { calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, SignJWT, type JWK } from "jose";
import { confirmMission, declaresMissionRequests, discoverMissionProfile, missionMetadata, requireMissionIntent } from "./mission-confirmation.js";
import { CANONICAL_RESOURCE, legacyIssuers } from "@mission/demo-data";

const REDIRECT_URI = "http://localhost:9999/cb";
const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** ES256 DPoP keypair the caller holds for the life of a mission credential. */
export interface DpopKeys {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface IssueOpts {
  /**
   * An OPTIONAL `login_hint`: a hint about the Approver, never the Mission
   * Subject (#826). The agent never names the Subject; the trusted approval
   * surface selects it.
   */
  loginHint?: string;
  acrValues?: string;
  maxAge?: string;
  /**
   * The untrusted `mission_intent` parameter VALUE, carried via PAR: the
   * Mission Intent Submission envelope `{intent, evidence?}` as a JSON string
   * (the semantic task context is its `intent` member).
   */
  missionIntent: string;
  /** Bound from approval, independent of the absolute Intent deadline. */
  lifetimeSeconds?: number;
  /** Require issuer-wide composition before submitting a task. */
  requireBindingProfile?: boolean;
  signedRequest?: boolean;
  /**
   * @spec mission#authority-proposal — the authority proposal: a JSON string
   * carrying the standard RFC 9396 authorization_details array, pushed through
   * PAR alongside mission_intent. Optional: absent means template-mode
   * derivation (task + policy alone).
   */
  authorizationDetails?: string;
  /**
   * @spec mission#scope-projection — requested `scope`, OPTIONAL: authority
   * comes through `authorization_details`, so a Mission client names only
   * OIDC values (e.g. "openid" to also receive an id_token) or, for a
   * `scope`-only target, the projected values it wants.
   */
  scope?: string;
}

/** The raw request params + responses at each leg, for the exhibit to print. */
export interface IssueArtifacts {
  par: { request: Record<string, string>; response: { request_uri: string } };
  decide: { request: { decision: string }; code: string };
  token: { request: Record<string, string>; response: Record<string, unknown> };
}

export interface IssuedMission {
  accessToken: string;
  /** Present when scope includes "openid" (identifies the user to the client). */
  idToken?: string;
  dpopKeys: DpopKeys;
  dpopJkt: string;
  artifacts: IssueArtifacts;
}

/**
 * The interaction session's cookie jar. The AS resolves an in-flight interaction
 * from its cookie alone, so submit -> complete/deny MUST carry the same jar; a
 * per-approval jar keeps concurrent submits from resolving each other's session.
 */
export type CookieJar = Map<string, string>;

/** The half-completed approval submit hands to complete/deny (jar + uid + PAR). */
export interface SubmittedApproval {
  /** The interaction uid the approver decides against. */
  uid: string;
  /** The per-approval cookie jar (interaction session). */
  jar: CookieJar;
  /** PAR artifacts, carried forward so complete can assemble IssuedMission.artifacts. */
  par: { request: Record<string, string>; response: { request_uri: string } };
}

/** PKCE verifier reused across submit/complete: PKCE binds verifier<->challenge
 * per code, not uniqueness across requests, so a constant is safe for concurrency. */
const PKCE_VERIFIER = "exhibit-verifier-0123456789-0123456789-0123456789";
const pkceChallenge = async (): Promise<string> =>
  Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER))).toString("base64url");

/** Cookie-jar accessors over a caller-owned Map (so the jar round-trips by reference). */
export function jarClosures(cookies: CookieJar): { cookieHeader: () => string; storeCookies: (res: Response) => void } {
  const cookieHeader = (): string => [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const storeCookies = (res: Response): void => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  return { cookieHeader, storeCookies };
}

/** private_key_jwt client-assertion signer for the agent confidential client. */
export async function clientAssertionSigner(asUrl: string, agentClientJwk: Record<string, unknown>): Promise<() => Promise<string>> {
  const clientKey = (await importJWK(agentClientJwk as JWK, "ES256")) as CryptoKey;
  return () =>
    new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setAudience(asUrl)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(clientKey);
}

/**
 * PAR -> authorize, stopping at the interaction (NO decide). Returns the uid +
 * the per-approval cookie jar + the PAR artifacts, so the approval can be parked
 * and completed (or denied) later by an out-of-band approver decision.
 */
export async function submitMissionApproval(
  asUrl: string,
  agentClientJwk: Record<string, unknown>,
  opts: IssueOpts,
): Promise<SubmittedApproval> {
  const cookies: CookieJar = new Map();
  const { storeCookies } = jarClosures(cookies);
  const clientAssertion = await clientAssertionSigner(asUrl, agentClientJwk);
  const challenge = await pkceChallenge();

  // @spec intent#metadata, derivation#metadata: mission_intent goes only to an
  // issuer that advertises Mission Intent, and a request without
  // authorization_details only to one that advertises Mission Authority
  // Derivation. Every request discovers first, with or without the profile.
  // @spec mission-base#metadata (#2095, D1415): each layer and profile is
  // discovered from its own member, never from `mission_supported`, whose
  // absence declares only that base-only requests are not accepted.
  // Legacy mode (#2095) skips these checks for an issuer the deployment
  // configures as legacy (`legacyIssuers`), and only where that issuer
  // advertises none of the Mission members this client reads: the
  // reference's default configuration. A missing `mission_supported` alone
  // never skips them. The migration to the Mission Record configuration
  // retires legacy mode.
  const metadata = opts.requireBindingProfile ? (await discoverMissionProfile(asUrl)).metadata : await missionMetadata(asUrl);
  const legacy = legacyIssuers().has(asUrl) && !declaresMissionRequests(metadata);
  if (!legacy) requireMissionIntent(metadata, { derived: !opts.authorizationDetails });
  const seconds = opts.lifetimeSeconds ?? 86400;
  if (!Number.isSafeInteger(seconds) || seconds <= 0) throw new Error("Invalid Mission lifetime");
  const parParams: Record<string, string> = {
    client_id: "ap-agent",
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    ...(opts.scope ? { scope: opts.scope } : {}),
    resource: CANONICAL_RESOURCE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    mission_expires_in: String(seconds),
    mission_intent: opts.missionIntent,
    ...(opts.loginHint ? { login_hint: opts.loginHint } : {}),
    ...(opts.acrValues ? { acr_values: opts.acrValues } : {}),
    ...(opts.maxAge !== undefined ? { max_age: opts.maxAge } : {}),
    ...(opts.authorizationDetails ? { authorization_details: opts.authorizationDetails } : {}),
  };
  let push = parParams;
  if (opts.signedRequest) {
    const key = await importJWK(agentClientJwk as JWK, "ES256");
    const request = await new SignJWT({
      ...parParams, mission_expires_in: seconds, mission_intent: JSON.parse(opts.missionIntent),
      ...(opts.authorizationDetails ? { authorization_details: JSON.parse(opts.authorizationDetails) } : {}),
    }).setProtectedHeader({ alg: "ES256", typ: "oauth-authz-req+jwt", kid: "ap-agent-auth" })
      .setIssuer("ap-agent").setAudience(asUrl).setJti(crypto.randomUUID()).setIssuedAt().setExpirationTime("1m").sign(key);
    push = { client_id: "ap-agent", request };
  }
  const parRes = await fetch(`${asUrl}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      ...push,
      client_assertion: await clientAssertion(),
      client_assertion_type: CLIENT_ASSERTION_TYPE,
    }).toString(),
  });
  const parBody = (await parRes.json()) as { request_uri?: string; error?: string };
  if (parRes.status !== 201 || !parBody.request_uri) {
    throw new Error(`PAR failed: ${parRes.status} ${JSON.stringify(parBody)}`);
  }
  const requestUri = parBody.request_uri;

  const authUrl = `${asUrl}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: requestUri })}`;
  const res = await fetch(authUrl, { redirect: "manual" });
  storeCookies(res);
  const location = res.headers.get("location") as string;
  if (!location?.includes("/interaction/")) {
    throw new Error(`authorize did not redirect to an interaction: ${location}`);
  }
  const uid = location.split("/interaction/")[1] as string;
  return { uid, jar: cookies, par: { request: parParams, response: { request_uri: requestUri } } };
}

/**
 * Redeem a code after the independent approval surface has resolved it.
 * This client helper possesses no approver credential or resolution callback.
 * DPoP is introduced only at /token, so the keypair is generated here. Returns
 * only the client-owned IssuedMission credential material.
 */
export async function redeemMissionApproval(
  asUrl: string,
  agentClientJwk: Record<string, unknown>,
  /** `par` is the request this client pushed: confirmation checks the response against it. */
  opts: { code: string; par: SubmittedApproval["par"]; expectedAccount?: string },
): Promise<IssuedMission> {
  const { code } = opts;
  const clientAssertion = await clientAssertionSigner(asUrl, agentClientJwk);

  const dpopKeys = await generateKeyPair("ES256", { extractable: true });
  const dpopPubJwk = await exportJWK(dpopKeys.publicKey);
  const dpopJkt = await calculateJwkThumbprint(dpopPubJwk);
  const dpopProof = (htu: string, htm: string, extra: Record<string, unknown> = {}): Promise<string> =>
    new SignJWT({ htu, htm, ...extra })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: dpopPubJwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(dpopKeys.privateKey);

  const tokenParams: Record<string, string> = {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: PKCE_VERIFIER,
    resource: CANONICAL_RESOURCE,
  };
  const tokenReq = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${asUrl}/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await dpopProof(`${asUrl}/token`, "POST", extra),
      },
      body: new URLSearchParams({
        ...tokenParams,
        client_assertion: await clientAssertion(),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
      }).toString(),
    });
  let tokenRes = await tokenReq();
  const nonce = tokenRes.headers.get("dpop-nonce");
  if (tokenRes.status === 400 && nonce) tokenRes = await tokenReq({ nonce });
  const tokenBody = (await tokenRes.json()) as Record<string, unknown>;
  if (tokenRes.status !== 200) {
    throw new Error(`token exchange failed: ${tokenRes.status} ${JSON.stringify(tokenBody)}`);
  }
  try {
    const submitted = opts.par.request.mission_intent;
    if (!submitted) throw new Error("Missing original Mission request");
    confirmMission(asUrl, JSON.parse(submitted).intent, tokenBody, opts.expectedAccount);
  } catch (error) {
    // Never present unconfirmed credentials for the task. RFC 7009 cleanup
    // is best effort, including when the deployment has no revocation route.
    for (const name of ["refresh_token", "access_token"]) {
      const token = tokenBody[name];
      if (typeof token !== "string" || !token) continue;
      try {
        await fetch(`${asUrl}/token/revocation`, {
          method: "POST", redirect: "error", signal: AbortSignal.timeout(3000),
          body: new URLSearchParams({ token, token_type_hint: name,
            client_assertion_type: CLIENT_ASSERTION_TYPE, client_assertion: await clientAssertion() }),
        });
      } catch {
        // A network failure cannot make this a successful redemption.
      }
    }
    throw error;
  }
  const accessToken = tokenBody.access_token as string;
  const idToken = tokenBody.id_token as string | undefined;
  return {
    accessToken,
    ...(idToken ? { idToken } : {}),
    dpopKeys,
    dpopJkt,
    artifacts: {
      par: opts.par,
      decide: { request: { decision: "approve" }, code },
      token: { request: tokenParams, response: tokenBody },
    },
  };
}

/**
 * POST an arbitrary grant to the AS /token endpoint with private_key_jwt client
 * authentication + a DPoP proof (same DPoP key, so a minted token's cnf.jkt
 * matches), including the mandatory dpop-nonce retry. Used to drive custom grants
 * (e.g. the AROP deferred grant) over real HTTP. Returns status + parsed body.
 */
export async function tokenGrantRequest(
  asUrl: string,
  agentClientJwk: Record<string, unknown>,
  dpopKeys: DpopKeys,
  params: Record<string, string>,
  /** The authenticating client; its key's kid is `<clientId>-auth`. */
  clientId = "ap-agent",
): Promise<{ status: number; body: Record<string, unknown> }> {
  const htu = `${asUrl}/token`;
  const clientKey = (await importJWK(agentClientJwk as JWK, "ES256")) as CryptoKey;
  const dpopPubJwk = await exportJWK(dpopKeys.publicKey);
  const clientAssertion = (): Promise<string> =>
    new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: `${clientId}-auth` })
      .setIssuer(clientId)
      .setSubject(clientId)
      .setAudience(asUrl)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(clientKey);
  const dpopProof = (extra: Record<string, unknown> = {}): Promise<string> =>
    new SignJWT({ htu, htm: "POST", ...extra })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: dpopPubJwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(dpopKeys.privateKey);
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/**
 * Build a resource-side DPoP proof with the SAME DPoP key the token is bound to
 * (so the proof's jwk thumbprint matches the token's cnf.jkt). The resource
 * server verifies htu/htm against this proof.
 *
 * @spec RFC 9449 §4.2 — pass the credential the proof accompanies and it
 * carries `ath` as well, naming that exact credential. A Resource Server
 * REQUIRES it; an Authorization Server endpoint that authenticates the client
 * separately does not.
 */
export async function dpopProofFor(
  dpopKeys: DpopKeys,
  htu: string,
  htm: string,
  accessToken?: string,
): Promise<string> {
  const jwk = await exportJWK(dpopKeys.publicKey);
  return new SignJWT({
    htu,
    htm,
    ...(accessToken !== undefined
      ? { ath: createHash("sha256").update(accessToken, "ascii").digest("base64url") }
      : {}),
  })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(dpopKeys.privateKey);
}
