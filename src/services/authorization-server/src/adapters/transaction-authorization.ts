/**
 * @spec txn-authorization#challenge-redemption, #two-phase-expiry,
 * #failure-semantics — the `transaction_authorization_endpoint`.
 *
 * The Presenting Client submits the RS-signed challenge together with the
 * Mission-bound access token as an RFC 8693 `subject_token`, authenticates as
 * itself, and proves possession of the challenge's `cnf` key. Initial
 * validation only ADMITS a workflow; the authorization result is the fresh
 * decision at completion, and the upstream pending/polling vocabulary carries
 * the states in between. Nothing here defines a second error vocabulary.
 */

import {
  actionsOf,
  missionInvariantsEqual,
  SUBJECT_TOKEN_TYPE_ACCESS_TOKEN,
  txnApprovalBindingDigest,
  type JsonValue,
  type TxnApprovalBinding,
  type TxnChallengeClaims,
} from "@mission/core";
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  jwtVerify,
  type CryptoKey,
  type JWK,
} from "jose";
import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  delegatedRoutingRefusal,
  isSubsetSetIgnoringCapabilitySources,
  isSubsetSetUnderIgnoringCapabilitySources,
  type ScopeProjectionMapping,
  unenforcedConstraintRefusal,
} from "@mission/core";
import { GateError, type MissionKernel } from "../kernel/kernel.js";
import {
  ChallengeError,
  type ChallengeIssuers,
  validateChallenge,
} from "../kernel/txn-challenge.js";
import { mintTransactionToken } from "../kernel/transaction-token.js";
import type { OperationProfileRegistry } from "../kernel/operation-profile.js";
import type { AuthorityEntry, MissionRecord } from "../kernel/types.js";
import { TxnWorkflowStore, type TxnWorkflowRecord } from "../kernel/txn-workflow-store.js";
import { type DpopProofReplay, dpopProofIatAcceptableAt } from "./dpop-replay.js";

/** @spec RFC 9449 Section 11.1, #1173 (D375): the replay cache is at its bound; refuse retryably. */
interface ReplayUnavailable {
  unavailable: true;
  retryAfterS: number;
}

/** 503 `temporarily_unavailable` with `Retry-After`: the request may succeed once capacity frees. */
function refuseReplayUnavailable(ctx: TxnCtx, r: ReplayUnavailable): void {
  fail(ctx, 503, "temporarily_unavailable", "DPoP proof replay state is at capacity");
  ctx.set("Retry-After", String(r.retryAfterS));
}

/**
 * The subset of the Access Request Service this endpoint uses. Structural so
 * the AS package needs no compile-time dependency on the ARS.
 */
export interface TxnArs {
  openForTxn(input: {
    txn: string;
    /** The Challenge-Issuing Resource `txn` is scoped to (the challenge `iss`). */
    resource: string;
    missionId: string;
    action: string;
    parameter_digest: string;
    subject: string;
    /**
     * @spec txn-authorization#applicability — why this operation is under an
     * action-bound approval: the matched entry's `requires_action_approval`
     * Common Constraint or the deployment's destination policy said so, as
     * opposed to the endpoint's own profile requirement.
     */
    requires_action_approval: boolean;
    /**
     * @spec txn-authorization#challenge-redemption step 5 — the COMPLETE
     * transaction the approval is bound to: `txn` and the resource, the
     * Mission, the operation's profile type and entry, the parameters' digest,
     * BOTH identities, the authenticated client, and the presenter key. The
     * approver adjudicates THIS, and nothing else can later claim it.
     */
    binding: TxnApprovalBinding;
    /** {@link txnApprovalBindingDigest} of `binding`; travels with the approval. */
    binding_digest: string;
  }): { taskId: string; state: string };
  getTask(taskId: string):
    | {
        state: string;
        approval?: {
          id: string;
          approved_at: string;
          approved_until: string;
          parameter_digest: string;
          /**
           * The binding the approval was OPENED under. Absent is never
           * equal to anything the TAS recomputes, so an approval that does
           * not carry one is refused like any other mismatch.
           */
          binding_digest?: string;
        };
      }
    | undefined;
}

/** The minimal Koa-ish context the AS's custom routes are handed. */
export interface TxnCtx {
  method: string;
  path: string;
  status: number;
  body: unknown;
  req: IncomingMessage;
  res: ServerResponse;
  set: (name: string, value: string) => void;
  get: (name: string) => string;
}

/**
 * @spec txn-authorization#challenge-redemption step 4 — the destination
 * resource policy consulted at admission. Deny ends the flow before any
 * approval is opened; `requires_approval` is the deployment's own half of the
 * approval requirement, OR'd with the matched entry's Common Constraint.
 */
export type DestinationPolicy = (input: {
  resource: string;
  action: string;
  missionId: string;
  clientId: string;
  subject: string;
  authorizationDetails: AuthorityEntry[];
}) => { decision: "permit" | "deny"; reason?: string; requires_approval?: boolean };

/**
 * @spec txn-authorization#challenge-redemption step 7 — the inputs the fresh
 * authorization decision runs on. The verified approval is CONTEXT here, never
 * a bearer bypass.
 */
export interface FreshDecisionInput {
  txn: string;
  missionId: string;
  /** The Challenge-Issuing Resource (the challenge `iss`). */
  resource: string;
  action: string;
  /** The operation's `authorization_details` `type` as pinned at admission. */
  operationType: string;
  /**
   * @spec txn-authorization#resource-challenge (#249): the Operation Profile
   * version the workflow recorded at admission, which its operation is read
   * under at completion.
   */
  profileVersion: string;
  clientId: string;
  /**
   * The DESTINATION-LOCAL subject: the `subject_token`'s own `sub`, in this
   * Authorization Server's namespace. This is what OAuth's `sub` means and what
   * the transaction token carries.
   */
  subject: string;
  /**
   * @spec mission#the-mission-claim — the issuer-qualified ORIGIN principal,
   * where the Origin Principal profile applies. It travels ALONGSIDE the local
   * subject, never in place of it: the cross-domain profile separates the two
   * deliberately, and a policy that needs the originating identity reads this
   * member rather than a local `sub` silently overwritten with a foreign value.
   */
  originPrincipal?: { iss: string; sub: string };
  parameterDigest: string;
  authorizationDetails: AuthorityEntry[];
  cnfJkt: string;
  approval: { id: string; approved_at: string; approved_until: string; parameter_digest: string };
}

/**
 * The deployment's entitlement and resource-policy decision, run FRESH at
 * redemption completion. Required: without it there is no step 7, and
 * completing step 6 alone must never issue.
 */
export type FreshDecision = (
  input: FreshDecisionInput,
) => Promise<{ decision: "permit" | "deny"; reason?: string }>;

/**
 * @spec txn-authorization#subject-namespaces — the configured namespace
 * policy: which `subject_token` issuers this TAS accepts, whether each shares
 * its own subject namespace, and the injective issuer-qualified mapping for
 * every accepted foreign namespace. Acceptance is configuration, never
 * inferred from request data. `establish` returns the destination-local
 * subject and the identity/version of the policy that produced it, or
 * undefined for an identity this TAS does not accept (an unaccepted issuer,
 * or a missing, ambiguous, stale, or disabled mapping): the caller refuses.
 */
export interface SubjectNamespacePolicy {
  establish(identity: { iss: string; sub: string }): { subject: string; policy: string } | undefined;
  /**
   * @spec txn-authorization#subject-establishment step 3 — the destination
   * mapping for an issuer-qualified origin principal, where the deployment
   * maintains one. When present, a mission whose `subject` maps to a
   * DIFFERENT destination-local principal than the established subject is
   * refused (co-resolution). Absent, the deployment has no origin mapping and
   * co-resolution has nothing further to compare beyond the Mission-invariant
   * equality of step 2.
   */
  resolveOrigin?(origin: { iss: string; sub: string }): string | undefined;
}

/** The default policy: this Authorization Server's own issuer is the one
 *  same-namespace issuer, and no foreign namespace is accepted. */
export function ownIssuerNamespace(issuer: string): SubjectNamespacePolicy {
  return {
    establish: (identity) =>
      identity.iss === issuer ? { subject: identity.sub, policy: "same-namespace:own-issuer" } : undefined,
  };
}

export interface TxnAuthorizationOptions {
  /** The accepted Challenge-Issuing Resources and their published keys. */
  challengeIssuers: ChallengeIssuers;
  ars: TxnArs;
  /** Signs the transaction token. */
  tokenKey: CryptoKey;
  tokenKid: string;
  /**
   * @spec txn-authorization#two-phase-expiry — the pending workflow's OWN
   * deployment-declared lifetime, independent of the challenge's `exp`.
   */
  workflowLifetimeSeconds: number;
  /** Deployment maximum for an issued transaction token (seconds). */
  maxTokenLifetimeSeconds: number;
  /**
   * @spec txn-authorization#challenge-redemption step 7 — the fresh
   * entitlement/policy decision at completion.
   */
  freshDecision: FreshDecision;
  /** Maximum age of an approval at the moment it is relied on (seconds). */
  maxApprovalAgeSeconds?: number;
  /** Poll cadence advertised to the client (seconds). */
  pollIntervalSeconds?: number;
  destinationPolicy?: DestinationPolicy;
  /**
   * @spec txn-authorization#resource-challenge — the Operation Profiles this
   * deployment recognizes, per Challenge-Issuing Resource and
   * `authorization_details` type. The registry is REQUIRED: an entry whose
   * (resource, type) no profile governs is an operation this TAS cannot read,
   * and it is refused at admission rather than interpreted structurally.
   */
  operationProfiles: OperationProfileRegistry;
  /**
   * @spec txn-authorization#subject-namespaces — defaults to
   * {@link ownIssuerNamespace}: only this AS's own issuer, same namespace.
   */
  subjectNamespaces?: SubjectNamespacePolicy;
  /** The pending-workflow table; defaulted per provider instance when unset. */
  store?: TxnWorkflowStore;
}

export interface TxnAuthorizationDeps {
  issuer: string;
  kernel: MissionKernel;
  /** Registered clients, for private_key_jwt authentication at this endpoint. */
  clients: Record<string, unknown>[];
  /**
   * @spec #831 (role binding): the public half of this AS's access-token
   * signing key alone, for verifying the presented `subject_token`. No other
   * role's key (a transaction token's above all) verifies one.
   */
  accessTokenJwks: { keys: JWK[] };
  dpopProofReplay: DpopProofReplay;
  /**
   * @spec txn-authorization#challenge-redemption step 1, step 7 — whether the
   * credential behind `jti` is STILL LIVE according to the issuer's own
   * records, resolved through the same issuance index introspection answers
   * from. A `subject_token`'s `exp` is a claim the credential makes about
   * itself; individual revocation (its delegation family destroyed, its grant
   * gone) happens at the issuer and is invisible in the JWT. Without this a
   * revoked credential keeps redeeming until its nominal expiry.
   */
  subjectTokenLive: (jti: string) => Promise<boolean>;
  now: () => Date;
  txn?: TxnAuthorizationOptions;
  /**
   * @spec mission#rs-enforcement — the AS's audience classification. A
   * transaction token that will carry `act` is issued only for a
   * Challenge-Issuing Resource classified `mission_aware`.
   */
  scopeProjection?: ScopeProjectionMapping;
}

const DEFAULT_POLL_INTERVAL_S = 5;

/**
 * Tolerance for clock disagreement between the Access Request Service that
 * stamps an approval and the Transaction Authorization Server that relies on
 * it (seconds). Bounded and explicit: without it a future-dated `approved_at`
 * would defeat the maximum-age check simply by being far enough ahead.
 */
const CLOCK_SKEW_S = 30;

/**
 * @spec txn-authorization#challenge-redemption step 5 — the COMPLETE
 * transaction an approval is opened against, recomputed from the workflow's
 * PINNED state. Admission builds it once; completion rebuilds it and compares
 * digests, so an approval adjudicated for any other transaction (another
 * Mission, principal, client, presenter key, operation or parameter set) is
 * refused however it reaches this workflow's task id.
 */
function approvalBindingFor(wf: {
  challenge: TxnChallengeClaims;
  clientId: string;
  subject: string;
  operationType: string;
}): TxnApprovalBinding {
  const origin = wf.challenge.mission.subject;
  return {
    resource: wf.challenge.iss,
    txn: wf.challenge.txn,
    mission: wf.challenge.mission,
    operation_type: wf.operationType,
    authorization_details: wf.challenge.authorization_details,
    parameter_digest: wf.challenge.parameter_digest,
    subject: wf.subject,
    ...(origin ? { origin_principal: origin } : {}),
    client_id: wf.clientId,
    cnf_jkt: wf.challenge.cnf.jkt,
  };
}

function fail(ctx: TxnCtx, status: number, error: string, description?: string): void {
  ctx.status = status;
  ctx.body = { error, ...(description ? { error_description: description } : {}) };
  ctx.set("cache-control", "no-store");
}

/**
 * The endpoint. `transaction_challenge` (+ `subject_token`) is an initial
 * submission; `transaction_authorization_id` is a poll.
 */
export async function handleTransactionAuthorization(
  deps: TxnAuthorizationDeps,
  ctx: TxnCtx,
  workflows: TxnWorkflowStore,
): Promise<void> {
  const txn = deps.txn;
  if (!txn) {
    fail(ctx, 501, "temporarily_unavailable", "transaction authorization is not configured");
    return;
  }
  const store = txn.store ?? workflows;
  const read = await readParams(ctx);
  if (!read.ok) {
    fail(ctx, 400, "invalid_request", read.description);
    return;
  }
  const params = read.params;

  // The TAS authenticates the Presenting Client. `client_id` on the issued
  // token is THIS authenticated identity, never a request assertion.
  const clientId = await authenticateClient(deps, params);
  if (typeof clientId === "object") {
    refuseReplayUnavailable(ctx, clientId);
    return;
  }
  if (!clientId) {
    fail(ctx, 401, "invalid_client", "client authentication failed");
    return;
  }

  // Proof of possession of the challenge's `cnf` key, bound to this endpoint.
  const proven = await verifyDpop(deps, ctx);
  if (typeof proven === "object") {
    refuseReplayUnavailable(ctx, proven);
    return;
  }
  if (!proven) {
    fail(ctx, 400, "invalid_dpop_proof", "a DPoP proof of the challenge cnf key is required");
    return;
  }

  const pollId = params.transaction_authorization_id;
  if (typeof pollId === "string" && pollId) {
    await poll(deps, txn, ctx, store, pollId, clientId, proven);
    return;
  }
  await admit(deps, txn, ctx, store, params, clientId, proven);
}

/**
 * @spec txn-authorization#challenge-redemption — initial submission. The seven
 * ordered checks run here through step 5; steps 6 and 7 are the completion.
 */
async function admit(
  deps: TxnAuthorizationDeps,
  txn: TxnAuthorizationOptions,
  ctx: TxnCtx,
  workflows: TxnWorkflowStore,
  params: Record<string, unknown>,
  clientId: string,
  provenJkt: string,
): Promise<void> {
  const challengeJws = params.transaction_challenge;
  const subjectToken = params.subject_token;
  if (typeof challengeJws !== "string" || !challengeJws) {
    fail(ctx, 400, "invalid_request", "transaction_challenge is required");
    return;
  }
  if (typeof subjectToken !== "string" || !subjectToken) {
    fail(ctx, 400, "invalid_request", "subject_token is required");
    return;
  }
  if (params.subject_token_type !== SUBJECT_TOKEN_TYPE_ACCESS_TOKEN) {
    fail(ctx, 400, "invalid_request", "subject_token_type must be an access token");
    return;
  }

  // @spec txn-authorization#two-phase-expiry — the challenge's `exp` bounds
  // ADMISSION: a late challenge is refused here, into a NEW workflow, never
  // revived into an existing one.
  let challenge: TxnChallengeClaims;
  try {
    challenge = await validateChallenge(challengeJws, txn.challengeIssuers, deps.issuer);
  } catch (e) {
    const code = e instanceof ChallengeError ? e.code : "invalid_claims";
    fail(ctx, 400, "invalid_grant", `challenge rejected (${code})`);
    return;
  }

  // 1. `subject_token`'s CLASS, audience against the challenge's `iss`, and its
  //    `cnf` against the proof presented on THIS request (which is also the key
  //    the challenge committed to).
  //
  //    The class is pinned POSITIVELY to the RFC 9068 access-token type this AS
  //    mints. Every other credential it signs -- above all a transaction token,
  //    which carries an audience, the Mission invariants, an authority set and a
  //    `cnf` of its own -- would otherwise satisfy the checks below and be
  //    replayable here as the subject's credential.
  let subject: Record<string, unknown>;
  try {
    ({ payload: subject } = (await jwtVerify(subjectToken, createLocalJWKSet(deps.accessTokenJwks as never), {
      typ: "at+jwt",
    })) as { payload: Record<string, unknown> });
  } catch {
    fail(ctx, 400, "invalid_grant", "subject_token did not verify");
    return;
  }
  // @spec txn-authorization#subject-establishment step 1 — the credential's
  // issuer-qualified identity. The signature above proves who SIGNED it; which
  // issuers this TAS accepts, and under which namespace, is the configured
  // policy's decision at step 2, never an inference from the request.
  const subjectIss = subject.iss;
  if (typeof subjectIss !== "string" || !subjectIss) {
    fail(ctx, 400, "invalid_grant", "subject_token carries no issuer");
    return;
  }
  // @spec txn-authorization#challenge-redemption step 1 — the credential's
  // IDENTITY, not merely its claims: `jti` is what the issuer's records are
  // consulted under. A credential this AS cannot name is one it cannot check
  // the liveness of, so it is refused rather than trusted on its `exp` alone.
  const subjectJti = subject.jti;
  if (typeof subjectJti !== "string" || !subjectJti) {
    fail(ctx, 400, "invalid_grant", "subject_token carries no jti");
    return;
  }
  if (!(await deps.subjectTokenLive(subjectJti))) {
    fail(ctx, 400, "invalid_grant", "subject_token is no longer live");
    return;
  }
  const aud = subject.aud;
  const audiences = Array.isArray(aud) ? aud : typeof aud === "string" ? [aud] : [];
  if (!audiences.includes(challenge.iss)) {
    fail(ctx, 400, "invalid_grant", "subject_token was not issued for the challenged resource");
    return;
  }
  const subjectCnf = (subject.cnf as { jkt?: string } | undefined)?.jkt;
  if (!subjectCnf || subjectCnf !== provenJkt || challenge.cnf.jkt !== provenJkt) {
    fail(ctx, 400, "invalid_grant", "the challenge, subject_token and proof are not the same key");
    return;
  }

  // 2. Exact equality of the challenge's `mission` and `subject_token`'s
  //    Mission invariants.
  if (!missionInvariantsEqual(challenge.mission, subject.mission)) {
    fail(ctx, 400, "invalid_grant", "challenge mission does not match subject_token");
    return;
  }

  // 3. The challenge's `authorization_details` within `subject_token`'s
  //    Authority Set under the subset rule, and applying to the challenge's
  //    resource. The Mission's CURRENT effective set is the funnel, so a
  //    contained capability cannot be laundered through an approval.
  //
  //    Reading the operation comes FIRST: whether an operation is within the
  //    Authority Set is a question about an operation this TAS can read, and an
  //    entry it cannot read is refused rather than measured structurally.
  const requested = challenge.authorization_details as unknown as AuthorityEntry[];
  const missionId = challenge.mission.id;

  // @spec txn-authorization#resource-challenge — the operation, read through
  // the Challenge-Issuing Resource's OWN Operation Profile. The profile
  // validates the complete entry and names the action; an entry no profile of
  // the resource reads is an operation this TAS cannot read, and `reason` is
  // display text that never becomes authorization input. (#249, D553) The
  // entry's fixed `type` does not version the profile: a carried
  // `resource_contract` reference names the version and must resolve, and
  // otherwise the resource's current version is recorded with the workflow.
  const operationType = typeof requested[0]?.type === "string" ? (requested[0].type as string) : "";
  const resolved = txn.operationProfiles.admit(
    challenge.iss,
    challenge.authorization_details[0] as JsonValue,
    deps.now(),
  );
  if (!resolved.ok) {
    fail(ctx, 400, "invalid_grant", resolved.reason);
    return;
  }
  const action = resolved.operation.action;
  const profileVersion = resolved.version;

  const record = deps.kernel.get(missionId);
  if (!record) {
    fail(ctx, 400, "invalid_grant", "unknown mission");
    return;
  }
  const active = deps.kernel.applyExpiry(record);
  if (active.state !== "active") {
    fail(ctx, 400, "invalid_grant", "mission is not active");
    return;
  }
  if (!requested.every((e) => e.resource === challenge.iss)) {
    fail(ctx, 400, "invalid_grant", "challenge authority does not apply to the challenged resource");
    return;
  }
  const subjectAuthority = (subject.authorization_details as AuthorityEntry[] | undefined) ?? [];
  // The issuable set: a request equal to a remainder containment modified,
  // where narrowing it is not permitted, is not carried (#1377, D1025).
  const effective = deps.kernel.issuableAuthoritySet(active);
  // @spec resource-access#qualified-narrowing (#1377, D1025): under the declared `narrowing`.
  const narrowing = deps.kernel.narrowingDeclaration();
  if (
    !isSubsetSetUnderIgnoringCapabilitySources(narrowing, requested, subjectAuthority) ||
    !isSubsetSetUnderIgnoringCapabilitySources(narrowing, requested, effective)
  ) {
    fail(ctx, 400, "invalid_grant", "challenge authority is outside the Authority Set");
    return;
  }

  // 4. `requires_action_approval` and destination resource policy. The
  //    requirement is the matched effective entry's Common Constraint OR the
  //    deployment's destination policy, so a delegated leaf carrying an
  //    ancestor's requirement is gated here even where deployment policy is
  //    silent about the action. The constraint is monotonic: either source
  //    alone establishes it, and neither can shed the other's.
  // @spec txn-authorization#subject-establishment steps 2 and 3 — the
  // destination-local subject comes from the configured namespace policy
  // applied to the issuer-qualified identity: copied unchanged for a
  // same-namespace issuer, injectively mapped for an accepted foreign one,
  // refused otherwise. The issuer-qualified origin principal stays in
  // `mission.subject`, preserved verbatim on the copied claim; flattening it
  // into `sub` would put a foreign namespace's identifier in a local OAuth
  // subject and lose the qualification the cross-domain profile exists to
  // keep.
  const namespaces = txn.subjectNamespaces ?? ownIssuerNamespace(deps.issuer);
  const sourceSub = String(subject.sub ?? "");
  const established = namespaces.establish({ iss: subjectIss, sub: sourceSub });
  if (!established) {
    fail(ctx, 400, "invalid_grant", "subject_token issuer is not accepted by namespace policy");
    return;
  }
  const subjectId = established.subject;
  // Step 3 co-resolution, where the deployment maintains an origin mapping:
  // an origin principal that maps to a DIFFERENT destination-local principal
  // than the one just established is a conflict, refused rather than blended.
  const originPrincipal = challenge.mission.subject;
  if (originPrincipal && namespaces.resolveOrigin) {
    const resolved = namespaces.resolveOrigin(originPrincipal);
    if (resolved !== undefined && resolved !== subjectId) {
      fail(ctx, 400, "invalid_grant", "origin principal and local subject resolve to different principals");
      return;
    }
  }
  const entryRequiresApproval =
    requiresActionApproval(subjectAuthority, challenge.iss, action) ||
    requiresActionApproval(effective, challenge.iss, action);
  const policy = txn.destinationPolicy?.({
    resource: challenge.iss,
    action,
    missionId,
    clientId,
    subject: subjectId,
    authorizationDetails: requested,
  });
  if (policy && policy.decision !== "permit") {
    fail(ctx, 400, "access_denied", policy.reason ?? "destination policy denied the operation");
    return;
  }
  const requiresApproval = entryRequiresApproval || policy?.requires_approval === true;

  // @spec mission#rs-enforcement — upstream actor context makes `act`
  // REQUIRED on the issued token, so it is a delegated Mission-bound token:
  // refused here, before the workflow is admitted or an approval opened,
  // unless the Challenge-Issuing Resource is classified Mission-aware.
  if (subject.act !== undefined || challenge.act !== undefined) {
    const refusal = delegatedRoutingRefusal(deps.scopeProjection, [challenge.iss]);
    if (refusal) {
      fail(ctx, 400, "invalid_target", refusal);
      return;
    }
  }
  // @spec resource-access#resource-access-type (#1266): the transaction token
  // is issued for the Challenge-Issuing Resource alone, so its entries carry
  // only `constraints` keys the mapping knows that resource enforces, before
  // the workflow is admitted or an approval opened.
  const unenforced = unenforcedConstraintRefusal(deps.scopeProjection, [challenge.iss], requested);
  if (unenforced) {
    fail(ctx, 400, "invalid_target", unenforced);
    return;
  }

  const nowS = Math.floor(deps.now().getTime() / 1000);

  // @spec txn-authorization#two-phase-expiry — the admission insert IS the
  // reservation, and it runs BEFORE any approval is opened: a repeated (or
  // concurrent) initial submission of the SAME admitted challenge loses the
  // race, returns the existing pending workflow, and never opens a second
  // approval. The row is created with no task; only the winner opens one.
  const { record: workflow, won } = workflows.admit({
    id: `txa_${randomBytes(12).toString("base64url")}`,
    taskId: "",
    challenge,
    clientId,
    subject: subjectId,
    missionId,
    action,
    // Pinned: a superseded Operation Profile version stays recognized for as
    // long as this workflow references it (the registry RETAINS it).
    operationType,
    profileVersion,
    // @spec txn-authorization#two-phase-expiry — the workflow's own
    // deployment-declared lifetime, NOT the challenge's remaining window.
    expiresAtS: nowS + txn.workflowLifetimeSeconds,
    subjectTokenExpS: typeof subject.exp === "number" ? subject.exp : nowS,
    // @spec txn-authorization#subject-establishment step 4 — the source
    // identity and the policy that produced the pinned subject, persisted so
    // completion can re-resolve the CURRENT policy against them.
    subjectTokenIss: subjectIss,
    subjectTokenSub: sourceSub,
    subjectPolicy: established.policy,
    subjectTokenJti: subjectJti,
    missionExpS: Math.floor(Date.parse(active.expires_at) / 1000),
    // Actor context from EITHER upstream carrier; its presence is what makes
    // `act` REQUIRED on the issued token.
    ...(subject.act !== undefined
      ? { act: subject.act }
      : challenge.act !== undefined
        ? { act: challenge.act }
        : {}),
    state: "pending",
  });

  // 5. Obtain or resolve a governed approval, bound to `txn`, the operation,
  //    `parameter_digest`, the resource, the Mission, the origin principal and
  //    the presenter key. This endpoint opens one for every admitted operation;
  //    the requirement above travels with it as the basis it rests on. An
  //    empty `taskId` on a workflow this caller did not win means an earlier
  //    submission reserved the slot and did not reach the ARS; opening is
  //    idempotent, so the retry resolves to that same approval.
  if (won || workflow.taskId === "") {
    const binding = approvalBindingFor(workflow);
    let taskId: string;
    try {
      ({ taskId } = txn.ars.openForTxn({
        txn: challenge.txn,
        resource: challenge.iss,
        missionId,
        action,
        parameter_digest: challenge.parameter_digest,
        subject: workflow.subject,
        requires_action_approval: requiresApproval,
        binding,
        binding_digest: txnApprovalBindingDigest(binding),
      }));
    } catch {
      // The correlation identity is already held by a DIFFERENT transaction.
      // Resolving to its approval would grant this operation one adjudicated
      // for something else, so admission fails closed here.
      fail(ctx, 400, "invalid_grant", "this txn is already bound to a different transaction");
      return;
    }
    workflows.recordTask(workflow.id, taskId);
  }
  respondAdmitted(ctx, txn, workflow, nowS);
}

function respondAdmitted(
  ctx: TxnCtx,
  txn: TxnAuthorizationOptions,
  workflow: TxnWorkflowRecord,
  nowS: number,
): void {
  ctx.status = 200;
  ctx.body = {
    transaction_authorization_id: workflow.id,
    expires_in: Math.max(1, workflow.expiresAtS - nowS),
    interval: txn.pollIntervalSeconds ?? DEFAULT_POLL_INTERVAL_S,
  };
  ctx.set("cache-control", "no-store");
}

/**
 * @spec txn-authorization#failure-semantics — the upstream pending/polling
 * states, applied unchanged. An admitted workflow still refuses here when a
 * fresh input no longer holds.
 */
async function poll(
  deps: TxnAuthorizationDeps,
  txn: TxnAuthorizationOptions,
  ctx: TxnCtx,
  workflows: TxnWorkflowStore,
  id: string,
  clientId: string,
  provenJkt: string,
): Promise<void> {
  const wf = workflows.get(id);
  // A workflow is only ever visible to the client and key that admitted it; an
  // unknown id and a foreign id are indistinguishable from the outside.
  if (!wf || wf.clientId !== clientId || wf.challenge.cnf.jkt !== provenJkt) {
    fail(ctx, 400, "invalid_grant", "unknown transaction_authorization_id");
    return;
  }
  if (wf.state === "denied") {
    fail(ctx, 400, "access_denied");
    return;
  }
  if (wf.state === "issued" && wf.issuedToken) {
    // @spec txn-authorization#two-phase-expiry, #failure-semantics — EXPIRY IS
    // CHECKED BEFORE THE STORED RESULT IS SERVED. A stored token past its own
    // `exp`, or one held by a workflow past its lifetime, is not an
    // authorization result any more: serving it would hand the client a dead
    // credential as a success and hide the terminal state behind a 200.
    const servedAtS = Math.floor(deps.now().getTime() / 1000);
    const remaining = (wf.issuedExpS ?? servedAtS) - servedAtS;
    if (remaining <= 0 || servedAtS >= wf.expiresAtS) {
      fail(ctx, 400, "expired_token");
      return;
    }
    // At most one authorization result per workflow: repeated polling after a
    // decision returns the SAME token (same jti), never a second issuance.
    respondWithToken(ctx, wf.issuedToken, remaining, wf.challenge.authorization_details);
    return;
  }
  // The completion checks, run as ONE pass. They run TWICE: once before the
  // fresh decision, and again immediately before the mint. An `await` on a
  // deployment's decision is a real window -- a revocation, a containment, an
  // expiry or a lifecycle transition can land inside it -- and a token minted
  // on inputs read before that window would be authorized by a state that no
  // longer holds. One helper, so the two passes cannot drift apart.
  const before = await completionChecks(deps, txn, wf, workflows);
  if (!before.ok) {
    fail(ctx, 400, before.error, before.description);
    return;
  }

  // 7. The FRESH authorization decision. Completion of step 6 alone MUST NOT
  //    issue and MUST NOT bypass this: every input below is re-read NOW, not
  //    replayed from admission.
  const fresh = await txn.freshDecision({
    txn: wf.challenge.txn,
    missionId: wf.missionId,
    resource: wf.challenge.iss,
    action: wf.action,
    operationType: wf.operationType,
    profileVersion: before.profileVersion,
    clientId: wf.clientId,
    subject: wf.subject,
    ...(wf.challenge.mission.subject ? { originPrincipal: wf.challenge.mission.subject } : {}),
    parameterDigest: wf.challenge.parameter_digest,
    authorizationDetails: before.permitted,
    cnfJkt: wf.challenge.cnf.jkt,
    approval: before.approval,
  });
  if (fresh.decision !== "permit") {
    fail(ctx, 400, "access_denied", fresh.reason ?? "the fresh authorization decision denied the operation");
    return;
  }

  // The fence: the whole pass again, on a RE-READ clock and re-read state, with
  // nothing between it and the mint. A permit is a statement about the moment
  // it was computed, not a licence to issue later.
  const after = await completionChecks(deps, txn, wf, workflows);
  if (!after.ok) {
    fail(ctx, 400, after.error, after.description);
    return;
  }
  const nowS = after.nowS;
  const exp = after.exp;

  // @spec txn-authorization#transaction-token — `parameter_digest` is copied
  // only after it has been verified against the challenge (the approval above
  // is bound to the same value), and `mission` is the challenge's profiled
  // members less `authority_hash`, which the mint drops
  // (@spec commitments#disclosure, #2095).
  //
  // The mint runs BEFORE the issuance slot is taken: a signing error here
  // leaves nothing reserved, so a later poll completes cleanly instead of
  // pending forever against a wedged, token-less reservation.
  const tokenJti = `mtt_${randomBytes(12).toString("base64url")}`;
  const token = await mintTransactionToken({
    issuer: deps.issuer,
    audience: wf.challenge.iss,
    jti: tokenJti,
    expS: exp,
    subject: wf.subject,
    clientId: wf.clientId,
    txn: wf.challenge.txn,
    authorizationDetails: wf.challenge.authorization_details,
    parameterDigest: wf.challenge.parameter_digest,
    mission: wf.challenge.mission,
    cnfJkt: wf.challenge.cnf.jkt,
    ...(wf.act !== undefined ? { act: wf.act as never } : {}),
    key: txn.tokenKey,
    kid: txn.tokenKid,
  });

  // @spec mission#issuance-gating (#250): a Mission that ends during the mint,
  // or later in this request, is refused at release by the release fence
  // (provider.ts), which runs after the request-path drain. The slot stays
  // taken: the Mission is terminal, so no later poll can serve this token or
  // mint another.
  //
  // At most one authorization result per (resource, txn): reserving the slot
  // and storing the token commit together, so a taken slot ALWAYS has its
  // token and a second token under a different jti is structurally impossible.
  if (!workflows.reserveAndRecordIssuance(wf.challenge.iss, wf.challenge.txn, wf.id, token, tokenJti, exp)) {
    if (workflows.issuanceHolder(wf.challenge.iss, wf.challenge.txn) === wf.id) {
      // A concurrent poll of THIS workflow won the slot: its token is already
      // stored (the reserve-and-record is atomic), so the losing mint is
      // discarded -- never returned, never observable -- and the stored token
      // is served, stably.
      const current = workflows.get(wf.id);
      if (current?.issuedToken) {
        respondWithToken(
          ctx,
          current.issuedToken,
          (current.issuedExpS ?? nowS) - nowS,
          current.challenge.authorization_details,
        );
        return;
      }
    }
    fail(ctx, 400, "access_denied", "this transaction already produced an authorization result");
    return;
  }
  respondWithToken(ctx, token, exp - nowS, wf.challenge.authorization_details);
}

/** One completion pass that refused, with the wire error it maps to. */
interface CompletionRefusal {
  ok: false;
  error: string;
  description?: string;
}

/** One completion pass that held, with everything the mint needs. */
interface CompletionPass {
  ok: true;
  /** The clock THIS pass read. */
  nowS: number;
  approval: NonNullable<ReturnType<TxnArs["getTask"]>>["approval"] & object;
  /** The permitted set, as pinned on the challenge. */
  permitted: AuthorityEntry[];
  /** The token's exp, computed from THIS pass's clock and Mission state. */
  exp: number;
  /** The Operation Profile version the operation was read under at completion (#249). */
  profileVersion: string;
}

/**
 * @spec txn-authorization#challenge-redemption steps 6 and 7,
 * #two-phase-expiry — every condition a transaction token's issuance rests on,
 * evaluated against the state and the clock AS OF THIS CALL.
 *
 * It is one function because it runs twice: before the deployment's fresh
 * decision, and again immediately before the mint. Nothing here is replayed
 * from admission except what the profile PINS (the challenge snapshot, the
 * `subject_token`'s own terms, the Mission's expiry at admission); everything
 * else -- the clock, the approval, the credential's liveness, Mission state,
 * the effective Authority Set -- is re-read.
 */
async function completionChecks(
  deps: TxnAuthorizationDeps,
  txn: TxnAuthorizationOptions,
  wf: TxnWorkflowRecord,
  workflows: TxnWorkflowStore,
): Promise<CompletionPass | CompletionRefusal> {
  const nowS = Math.floor(deps.now().getTime() / 1000);
  // @spec txn-authorization#two-phase-expiry — the workflow's OWN lifetime is
  // what expires here. An async approval completing after the challenge's exp
  // but within this window still issues; the challenge exp is already consumed.
  if (nowS >= wf.expiresAtS) return { ok: false, error: "expired_token" };
  // The workflow reserved admission but has not opened its approval yet (a
  // crash between the two, or a concurrent submission still in flight). There
  // is nothing to decide on yet; the workflow's own lifetime bounds the wait.
  if (!wf.taskId) return { ok: false, error: "authorization_pending" };

  // @spec txn-authorization#resource-challenge — the operation is re-read
  // through the profile version this workflow PINNED, which the registry
  // retains for exactly as long as a workflow references it. Superseding a
  // version stops NEW challenges naming it; it never revises the basis of a
  // workflow already admitted under it. A version the deployment no longer
  // retains at all is an operation this TAS can no longer read, and refuses.
  // @spec txn-authorization#resource-challenge (#249): an entry carrying a
  // `resource_contract` reference is resolved again here, and one that no
  // longer resolves (retired, changed, or past its retention) refuses. A
  // workflow admitted before the store recorded versions (no
  // `profileVersion`) completes only under the binding the deployment
  // declares for its `(iss, type)`, never under today's version; with none,
  // its original binding is unknowable and the refusal is terminal. An entry
  // refused for carrying no reference the operation now requires says so;
  // every other refusal here keeps the one description (D1078).
  const entry = wf.challenge.authorization_details[0] as JsonValue;
  const pinnedOperation =
    wf.profileVersion === undefined
      ? txn.operationProfiles.completeLegacy(wf.challenge.iss, wf.operationType, entry)
      : txn.operationProfiles.complete(wf.challenge.iss, wf.profileVersion, entry, deps.now());
  if (!pinnedOperation.ok || pinnedOperation.operation.action !== wf.action) {
    if (!pinnedOperation.ok && "terminal" in pinnedOperation && pinnedOperation.terminal) {
      workflows.setState(wf.id, "denied");
    }
    return {
      ok: false,
      error: "access_denied",
      description:
        !pinnedOperation.ok && pinnedOperation.missingReference
          ? pinnedOperation.reason
          : "the Operation Profile version this workflow was admitted under no longer resolves it",
    };
  }

  const task = txn.ars.getTask(wf.taskId);
  if (task?.state === "denied") {
    workflows.setState(wf.id, "denied");
    return { ok: false, error: "access_denied" };
  }
  // 6. The approval's status, scope, grant time, maximum age and
  //    `approved_until`.
  if (!task || task.state !== "approved" || !task.approval) {
    return { ok: false, error: "authorization_pending" };
  }
  // The approval is only ever SATISFIED by approval state. A stronger
  // authentication context on `subject_token` (RFC 9470 step-up) proves who is
  // present; it never stands in for this, and nothing below reads it.
  const approval = task.approval;
  if (approval.parameter_digest !== wf.challenge.parameter_digest) {
    return { ok: false, error: "access_denied", description: "approval is not bound to the challenged operation" };
  }
  // The approval is bound to the WHOLE transaction, not to its parameters: the
  // digest above identifies the operation's parameters, and the same parameters
  // are reachable under another Mission, principal, client or presenter key.
  // The expected binding is recomputed from THIS workflow's pinned state, so an
  // approval opened under any other transaction is refused here -- before the
  // fresh decision ever sees it as context.
  if (approval.binding_digest !== txnApprovalBindingDigest(approvalBindingFor(wf))) {
    return { ok: false, error: "access_denied", description: "approval is not bound to this transaction" };
  }
  const approvedUntilS = Math.floor(Date.parse(approval.approved_until) / 1000);
  const approvedAtS = Math.floor(Date.parse(approval.approved_at) / 1000);
  const maxAgeS = txn.maxApprovalAgeSeconds ?? 300;
  if (!Number.isFinite(approvedUntilS) || approvedUntilS <= nowS) {
    return { ok: false, error: "access_denied", description: "approval is no longer current" };
  }
  if (!Number.isFinite(approvedAtS) || nowS - approvedAtS > maxAgeS) {
    return { ok: false, error: "access_denied", description: "approval is older than the maximum age" };
  }
  // Approval time sanity, bounded by an explicit skew allowance. A grant time
  // in the FUTURE would otherwise pass the maximum-age check by construction
  // (its age is negative), and an approval whose validity ends before it began
  // never described a window at all.
  if (approvedAtS > nowS + CLOCK_SKEW_S) {
    return { ok: false, error: "access_denied", description: "approval was granted in the future" };
  }
  if (approvedUntilS < approvedAtS) {
    return { ok: false, error: "access_denied", description: "approval validity ends before it was granted" };
  }

  // The subject's credential, on BOTH terms: the expiry it asserts about
  // itself, and whether the issuer still stands behind it. Individual
  // revocation is invisible in the JWT, so the second is the authoritative one.
  if (wf.subjectTokenExpS <= nowS) {
    return { ok: false, error: "access_denied", description: "subject_token is no longer valid" };
  }
  if (!(await deps.subjectTokenLive(wf.subjectTokenJti))) {
    return { ok: false, error: "access_denied", description: "subject_token is no longer live" };
  }
  // @spec txn-authorization#subject-establishment step 5 — the CURRENT
  // namespace policy, resolved against the persisted source identity, must
  // still produce the pinned subject: a mapping removed, disabled, or
  // repointed since admission refuses here, before the fresh decision and on
  // the post-decision pass again, never silently minting under a subject the
  // deployment no longer stands behind.
  const currentSubject = (txn.subjectNamespaces ?? ownIssuerNamespace(deps.issuer)).establish({
    iss: wf.subjectTokenIss,
    sub: wf.subjectTokenSub,
  });
  if (!currentSubject || currentSubject.subject !== wf.subject) {
    return { ok: false, error: "access_denied", description: "subject mapping is no longer current" };
  }

  let gated: MissionRecord;
  try {
    // The lineage-grade active gate, not a bare derivation gate: a non-active
    // ancestor refuses here too.
    gated = deps.kernel.gateActive(wf.missionId);
  } catch (e) {
    if (e instanceof GateError) return { ok: false, error: "access_denied", description: e.message };
    throw e;
  }
  // Containment may have narrowed the Mission since admission, so the subset
  // rule is recomputed against the CURRENT issuable set, never the pinned one.
  const permitted = wf.challenge.authorization_details as unknown as AuthorityEntry[];
  if (
    !isSubsetSetUnderIgnoringCapabilitySources(
      deps.kernel.narrowingDeclaration(),
      permitted,
      deps.kernel.issuableAuthoritySet(gated),
    )
  ) {
    return {
      ok: false,
      error: "access_denied",
      description: "challenge authority is no longer within the effective Authority Set",
    };
  }

  // @spec txn-authorization#transaction-token — the earliest of approval
  // freshness, subject_token validity, Mission expiry (pinned AND current, so a
  // Mission extended mid-workflow cannot widen it), the workflow's remaining
  // lifetime, and the deployment maximum. Never the challenge's exp.
  const exp = Math.min(
    approvedUntilS,
    wf.subjectTokenExpS,
    wf.missionExpS,
    Math.floor(Date.parse(gated.expires_at) / 1000),
    wf.expiresAtS,
    nowS + txn.maxTokenLifetimeSeconds,
  );
  if (exp <= nowS) {
    return { ok: false, error: "access_denied", description: "no lifetime remains for a transaction token" };
  }
  return { ok: true, nowS, approval, permitted, exp, profileVersion: pinnedOperation.version };
}

/**
 * The standard OAuth token response; no bespoke members ride alongside it.
 * `authorization_details` is the RFC 9396 response parameter, carrying the
 * EXACT permitted set -- identical to the token's own claim -- so a client
 * learns what was authorized without inspecting the token.
 */
function respondWithToken(
  ctx: TxnCtx,
  accessToken: string,
  expiresIn: number,
  authorizationDetails: JsonValue[],
): void {
  ctx.status = 200;
  ctx.body = {
    access_token: accessToken,
    token_type: "DPoP",
    // The REAL remaining lifetime. A floor of 1 would report a second of life
    // on a credential with none, so both callers establish `expiresIn > 0`
    // before reaching here and a workflow with none returns `expired_token`.
    expires_in: expiresIn,
    authorization_details: authorizationDetails,
  };
  ctx.set("cache-control", "no-store");
}

/**
 * @spec txn-authorization#applicability — whether the entry covering this
 * operation carries the `requires_action_approval` Common Constraint. The
 * kernel normalizes the constraint onto every delegated child entry at
 * creation, so the effective entry a leaf presents carries an ancestor's
 * requirement even where the child's own proposal omitted the member.
 */
export function requiresActionApproval(
  entries: readonly AuthorityEntry[],
  resource: string,
  action: string,
): boolean {
  // @spec mission#other-types (D1497 F4): an entry naming no action grants
  // none by name, so it is not the entry covering the operation.
  return entries.some(
    (e) =>
      e.resource === resource &&
      actionsOf(e)?.includes(action) === true &&
      e.constraints?.requires_action_approval === true,
  );
}

/**
 * Client authentication (private_key_jwt), the same idiom the token endpoint's
 * confidential clients use. The assertion's `jti` is single-use within the
 * proof window, in its own namespace so it cannot collide with a DPoP `jti`.
 *
 * The ASSERTION names the client: RFC 7523 fixes `iss` and `sub` to the client
 * identifier, so the registered record is selected from that identity and
 * verified under THAT client's keys alone. A `client_id` parameter is only ever
 * corroboration and MUST agree; an assertion no registered client claims is
 * refused rather than checked against some other client's record.
 */
async function authenticateClient(
  deps: TxnAuthorizationDeps,
  params: Record<string, unknown>,
): Promise<string | ReplayUnavailable | undefined> {
  const assertion = params.client_assertion;
  if (
    typeof assertion !== "string" ||
    params.client_assertion_type !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
  ) {
    return undefined;
  }
  let asserted: string | undefined;
  try {
    const claims = decodeJwt(assertion);
    asserted = typeof claims.iss === "string" && claims.iss === claims.sub ? claims.iss : undefined;
  } catch {
    return undefined;
  }
  if (!asserted) return undefined;
  const presented = typeof params.client_id === "string" ? params.client_id : undefined;
  if (presented !== undefined && presented !== asserted) return undefined;
  const client = deps.clients.find((c) => c.client_id === asserted);
  const jwks = client?.jwks as { keys: JWK[] } | undefined;
  if (!client || !jwks?.keys?.length) return undefined;
  try {
    const { payload } = await jwtVerify(assertion, createLocalJWKSet(jwks as never), {
      issuer: asserted,
      subject: asserted,
      audience: [deps.issuer, `${deps.issuer}/transaction`],
    });
    // @spec RFC 7523 §3 — `exp` is REQUIRED on a client assertion. jose only
    // validates it when present, so an assertion omitting it would otherwise
    // authenticate forever.
    if (typeof payload.exp !== "number") return undefined;
    if (typeof payload.jti !== "string") return undefined;
    // The assertion's jti shares the proof replay cache: at its bound a new
    // one cannot be recorded either, so it is refused retryably too.
    const admission = deps.dpopProofReplay.admit(`ca:${payload.jti}`);
    if (!admission.admitted) {
      return admission.reason === "full" ? { unavailable: true, retryAfterS: admission.retryAfterS } : undefined;
    }
    return asserted;
  } catch {
    return undefined;
  }
}

/**
 * Verify the DPoP proof presented on this request and return the proven key
 * thumbprint. The proof is bound to THIS endpoint (htu/htm) and its `jti` is
 * single-use within the acceptance window.
 */
async function verifyDpop(deps: TxnAuthorizationDeps, ctx: TxnCtx): Promise<string | ReplayUnavailable | undefined> {
  const proofJws = ctx.get("dpop");
  if (!proofJws) return undefined;
  try {
    const header = decodeProtectedHeader(proofJws);
    const jwk = header.jwk as (JWK & { d?: string }) | undefined;
    if (!jwk || jwk.d !== undefined) return undefined;
    const jkt = await calculateJwkThumbprint(jwk as never);
    const { payload } = await jwtVerify(proofJws, jwk as never, { typ: "dpop+jwt" });
    if (payload.htu !== `${deps.issuer}/transaction` || payload.htm !== "POST") return undefined;
    // @spec RFC 9449 §4.2/§4.3 — `iat` is REQUIRED and the proof is only
    // accepted within the asymmetric window the token endpoint uses (60 s
    // ahead, 240 s behind): a captured proof stops being usable, and a
    // future-dated one never starts. The whole acceptance interval fits inside
    // the replay cache's memory of the jti.
    if (typeof payload.iat !== "number") return undefined;
    if (!dpopProofIatAcceptableAt(payload.iat, deps.now().getTime())) return undefined;
    if (typeof payload.jti !== "string") return undefined;
    const admission = deps.dpopProofReplay.admit(payload.jti);
    if (!admission.admitted) {
      return admission.reason === "full" ? { unavailable: true, retryAfterS: admission.retryAfterS } : undefined;
    }
    return jkt;
  } catch {
    return undefined;
  }
}

/** The request body this endpoint will read at all (bytes). */
const MAX_BODY_BYTES = 64 * 1024;

/**
 * @spec txn-authorization#challenge-redemption — the parameters that decide who
 * is asking, for what, under which credential. A repeated occurrence of any of
 * them is a request with two answers to one question: whichever the server
 * happens to read, some other participant (a proxy, a log, the client itself)
 * may read the other. They are single-valued here, and a repetition is refused
 * rather than resolved.
 */
const SINGLE_VALUED_PARAMS = [
  "transaction_challenge",
  "subject_token",
  "subject_token_type",
  "client_id",
  "client_assertion",
  "client_assertion_type",
  "transaction_authorization_id",
] as const;

type ParamsResult =
  | { ok: true; params: Record<string, unknown> }
  | { ok: false; description: string };

/**
 * Read the request body as an OAuth request: `application/x-www-form-urlencoded`
 * and nothing else. This is a token-endpoint-shaped request, and accepting a
 * second body format would mean two parsers deciding what the same request
 * says. The body is bounded, and the security-sensitive parameters are
 * single-valued.
 */
async function readParams(ctx: TxnCtx): Promise<ParamsResult> {
  const contentType = (ctx.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (contentType !== "application/x-www-form-urlencoded") {
    return { ok: false, description: "content-type must be application/x-www-form-urlencoded" };
  }
  const chunks: Buffer[] = [];
  let size = 0;
  let oversize = false;
  // Drain even past the cap: the request is refused, not left half-read on a
  // connection the server then has to reset.
  for await (const chunk of ctx.req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > MAX_BODY_BYTES) oversize = true;
    if (!oversize) chunks.push(buf);
  }
  if (oversize) return { ok: false, description: "request body is too large" };
  const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
  for (const name of SINGLE_VALUED_PARAMS) {
    if (form.getAll(name).length > 1) {
      return { ok: false, description: `${name} MUST NOT appear more than once` };
    }
  }
  return { ok: true, params: Object.fromEntries(form) };
}

/** A fresh workflow table (one per provider instance). */
export function newTxnWorkflows(): TxnWorkflowStore {
  return new TxnWorkflowStore();
}
