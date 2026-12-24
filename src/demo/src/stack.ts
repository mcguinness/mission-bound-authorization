/**
 * The composed demo stack: every service wired in one process against a shared
 * in-memory state and one live OpenFGA. This is the single object the exhibit
 * runner, the trace run, and the browser BFF all drive, so all three "see it"
 * surfaces exercise the identical enforcement path.
 */

import { randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { IssuerKeys } from "@mission/core";
import { createRemoteJWKSet, exportJWK, generateKeyPair } from "jose";
import {
  type KernelStoreConfig,
  ALL_PROVIDER_CAPABILITIES,
  APPROVER_LOGIN_CALLBACK_PATH,
  ApprovalSessionStore,
  assertStandingPaymentExactProfile,
  type AuthorityEntry,
  type BudgetExposurePort,
  buildAuthorizationServer,
  evaluateApprovalFloor,
  MISSION_APPROVAL_SCOPE,
  type ChallengeIssuers,
  CatalogProvider,
  type DeferralStore,
  type DischargeAuthorityPolicy,
  type DispatchPolicies,
  issueCrossDomainGrant,
  resolveDestinationClientId,
  type IssuerEvidenceStore,
  MissionKernel,
  mintActivationPolicyRef,
  OperationProfileRegistry,
  type ProviderCapability,
  type SigningKeySource,
  startupRemediationNotices,
  validateMissionIntent,
} from "@mission/authorization-server";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, CATALOG_SERVICES, CONTAINMENT_POLICY, DERIVATION_POLICY, loadStandingPaymentDeployment, parseRequestProvenanceConfig, RAS_LOCAL_POLICY, MAS_JOIN, type MasJoinPolicy, readTopologyKeys, REQUEST_PROVENANCE_CONFIG, type SeededTrustedSource, type StandingPaymentDeployment, TOPOLOGY, trustedKids, USERS } from "@mission/demo-data";
import { loadEvidenceKeyFile } from "./evidence-key-files.js";
import { composedTrustAnchor } from "./ras-trust-anchor.js";
import {
  budgetCounterId,
  type IdempotencyClaimDomain,
  loadRuntimePosture,
  RUNTIME_POSTURE,
  type RuntimePosture,
  type Fga,
  type MissionView,
} from "@mission/pdp";
import {
  ActorRecords,
  buildEvidenceKeyResolver,
  CANONICAL_RESOURCE,
  Connectors,
  createHttpMcpChannel,
  createHttpMediatedClient,
  type DpopKeys,
  EvidenceRetentionStore,
  EvidenceStore,
  type HttpMcpChannel,
  type KeyRoles,
  type LoadedView,
  McpPaymentsServer,
  type MediatedToolResult,
  type MissionReference,
  OutcomeReconciler,
  PaymentsStore,
  Pep,
  type PepDeps,
  type ReceiptIssuerScope,
  type ResourceMetadataServer,
  startResourceMetadataServer,
  type TokenFacts,
  type WriteReservationStore,
} from "@mission/mcp-payments";
import { ResourceAuthorizationServer } from "@mission/ras";
import { SaasMcpServer } from "@mission/mcp-saas";
import { signStatement, TransparencyService, type Receipt, type SignedStatement } from "@mission/transparency";
import { ConsoleBff } from "@mission/console-bff";
import { protectedConsoleOperations } from "./console-operations.js";
import { agentRevocationEvidence } from "./revocation-evidence.js";
import type { AccessRequestService } from "@mission/access-request";
import { openResourcePolicyStore, type ResourcePolicyStore } from "./resource-policy-store.js";
import { type ApprovalConsole, type ApproverLogin, recordApproverLogin, type UpstreamApprovalConsole } from "./approval-console.js";
import { type ApproverAccount, type ApproverIdp, type CompletedLogin, startApproverIdp } from "./approver-idp.js";
import { REQUEST_INTAKE_CLIENT_ID, type RequestIntakeService, startRequestIntake } from "./request-intake.js";
import { type LifecycleConsoleCredentials, newLifecycleConsole } from "./lifecycle-client.js";
import { kernelBudgetBinding, kernelMissionView, kernelMissionViewFor } from "./kernel-mission-view.js";
import { assemblePaymentsResource } from "./payments-resource.js";
import { paymentsTransactionAuthorization } from "./payments-txn-authorization.js";

export { withServedEstablishmentModes } from "./payments-resource.js";
import { defaultMissionExpiry } from "./mission-expiry.js";

/** Logical issuer for the in-process (non-auth-server) surfaces. */
export const ISS = TOPOLOGY.issuers.as;
/** The second trust domain (LedgerCloud) for the cross-domain leg (M9). */
export const RAS_ISS = TOPOLOGY.issuers.ras;

/**
 * D332, as W2 slice 6 amends it (D1441 F): the AS capabilities the as-native
 * target enables beyond the always-on issuance profile: Introspection,
 * Revocation propagation and Derivation Limits, on as they were before each
 * became a capability (#2018), plus `transaction-authorization`, where the
 * remittance action-bound approval redeems its challenge. The target adopts
 * the record policy, and its record operator ends a Mission with the
 * `DELETE` at the Mission Record endpoint. Every other optional capability
 * is off, and so are the dev
 * ordinary-token route (`dev-token`) and dev ordinary issuance.
 * `src/docs/initial-runtime-deployment.md` §2 and §9 state the set.
 */
export const AS_NATIVE_CAPABILITIES: ReadonlySet<ProviderCapability> = new Set<ProviderCapability>([
  "introspection",
  "revocation-propagation",
  "derivation-limits",
  "transaction-authorization",
]);

/** The cross-domain / real-issuance extras, present only with withAuthServer. */
export interface AuthServerExtras {
  /** Base URL of the running AS provider (all OAuth endpoints derive from it). */
  asUrl: string;
  /** The agent confidential client's private JWK (private_key_jwt signer). */
  agentClientJwk: Record<string, unknown>;
  /**
   * The sub-agent client's private JWK: a dispatched instance's selected Agent,
   * which redeems the Dispatch Handoff as itself (@spec mission-template#dispatch-handoff).
   */
  childClientJwk: Record<string, unknown>;
  /** Trusted console/driver only. Never included in agent dependencies or tool results. */
  approverServiceToken: string;
  /**
   * @spec status#mission-status-authentication (D1466): the operator's service
   * token for the AS's administrative routes (Mission Templates, the dev
   * ordinary-token route), generated at this boot and registered explicitly
   * with no operational grant: it authorizes no Lifecycle operation, no
   * discharge and no Status read. The record policy loads no shipped
   * development principal. Trusted console/driver only.
   */
  operatorServiceToken: string;
  /**
   * @spec mission#approval-authentication (#826, D425) — the trusted
   * console's Approver on the browser approval surface: Bob. A high-risk
   * approval needs it, because the published approval-authentication floor
   * accepts no headless approval service's registration. Under the
   * `as-native` target Bob logs in at each approval through the upstream
   * provider (#1320, D496: his password and the one-time code his device
   * receives), and the AS records the context of the ID Token it validates;
   * the shared composition presents the recorded, simulated login
   * ({@link DemoStack.approverLogin}). Trusted console/driver only, like the
   * token.
   */
  approverConsole: ApprovalConsole | UpstreamApprovalConsole;
  /**
   * @spec mission#approval-authentication (#1320, D496): the upstream
   * OpenID Provider the `as-native` target's approval surface logs its
   * Approver in through: its issuer and every login it completed, with the
   * factors it verified and the `acr` it asserted. Absent on the shared
   * composition.
   */
  approverProvider?: { issuer: string; logins: readonly CompletedLogin[] };
  /**
   * @spec request-provenance#capture (#939 slice 2b-2, D1221): the demo
   * request intake the `as-native` target starts under its opt-in
   * `requestIntake` option, and the originator's account at the upstream
   * provider: Alice's password and enrolled device, generated at this boot
   * and distinct from the Approver's. Trusted console/driver only, like the
   * Approver's account. Absent without the option.
   */
  requestIntake?: { service: RequestIntakeService; originator: ApproverAccount };
  /**
   * @spec status#lifecycle-authorization: the dedicated lifecycle console's
   * private-key-JWT credential at the advertised Mission Lifecycle endpoint. It
   * generated its own key; the AS holds only the public half and binds the
   * `mission_lifecycle` grant to this client alone. Trusted console only.
   * Absent under the `as-native` target, which serves no Lifecycle endpoint
   * (W2 slice 6).
   */
  lifecycleConsole?: LifecycleConsoleCredentials;
  /**
   * @spec mission-base#management (W2 route retirement, D1441 B and C): the
   * composition's record operator, which ends a Mission of `ap-agent` by its
   * identifier with HTTP Basic at the Mission Record endpoint and holds no
   * other authority, no read included. Evidence is read separately, by
   * `ap-agent`'s own endpoint token. `demo-record-operator` in the shared
   * composition; `as-native-record-operator` under the `as-native` target
   * (W2 slice 6). Trusted console only.
   */
  recordOperator: { id: string; secret: string };
  /** AROP Deferred Token Response store (drive open/approve/deny headlessly). */
  deferrals: DeferralStore;
  ras: ResourceAuthorizationServer;
  saas: SaasMcpServer;
  rasIssuer: string;
  saasResource: string;
  /**
   * @spec containment#protected-events — the config-seeded trusted protected-event
   * sources with their PER-BOOT keypairs (D25), threaded straight from BuiltAs.
   * seedTrustedSources() mints a fresh keypair per boot, so the private half is
   * unreachable except by reference; the exhibit signs a SOC report (svc:soc)
   * with it to drive real containment (AAM Trust Ratchet).
   */
  protectedEventSources: SeededTrustedSource[];
  /** Issue an ID-JAG cross-domain grant from a mission, DPoP-bound to cnfJkt. */
  issueCrossDomainGrant: (
    missionId: string,
    cnfJkt: string,
  ) => Promise<{ grant: string; jti: string; audienceScoped: AuthorityEntry[] }>;
  /**
   * Stop the AS HTTP listener and the txn-challenge discovery listener, and
   * under `as-native` the upstream provider and, with `requestIntake`, the
   * request intake; resolves once every port is released (the exhibit calls
   * this before exit).
   */
  closeAuthServer: () => Promise<void>;
  /**
   * The capability set the AS was built with, as the AS reports it
   * (`BuiltAs.capabilities`): {@link AS_NATIVE_CAPABILITIES} under the
   * `as-native` target. Absent: the full reference assembly, every capability
   * on.
   */
  capabilities?: ReadonlySet<ProviderCapability>;
  /**
   * @spec mission-base#lifecycle (W2, D1460 T-F2): the capabilities whose
   * surfaces the AS serves, as the AS reports it
   * (`BuiltAs.servedCapabilities`), beside the configured set: under the
   * record policy RFC 7009 token revocation is served though the set leaves
   * it off.
   */
  servedCapabilities: ReadonlySet<ProviderCapability>;
  /**
   * Whether the AS armed its dev ordinary-token route, as the AS reports it
   * (`BuiltAs.devOrdinaryIssuance`). False on the `as-native` target (D332)
   * unless its test fixture is on.
   */
  devOrdinaryIssuance: boolean;
  /** @spec #831: whether the AS signs with a key ring's durable keys or keys generated at this boot. */
  signingKeyMode: "ring" | "ephemeral";
}

export interface DemoStack {
  kernel: MissionKernel;
  /**
   * @spec mission#approval-authentication (#826, D425) — the console
   * Approver's recorded login (Bob, `mfa`, recorded when the stack is
   * composed). The shared composition's approval console presents it, and
   * the demo's direct kernel approvals check the floor against it. Simulated
   * (that composition has no Approver identity provider); `logInAgain`
   * records a new one. The `as-native` target's console does not use it: its
   * Approver logs in through the upstream provider at each approval (#1320).
   */
  approverLogin: ApproverLogin;
  fga: Fga;
  modelId: string;
  payments: PaymentsStore;
  evidence: EvidenceStore;
  /**
   * @spec runtime-evidence#execution-evidence-object (Retention), #594 W4-8,
   * #821: the durable retention store behind `evidence`, open single-writer
   * on its configured file for this stack's lifetime: the records the PEP
   * retains and its per-emitter sequences. Exposed so an operator surface can
   * read what is retained. Close it with `evidenceRetention.close()`.
   */
  evidenceRetention: EvidenceRetentionStore;
  /**
   * @spec runtime-evidence#evidence-integrity-signing-keys (#821, #831): the
   * verification key sets this boot publishes: in a durable file beside the
   * retention file with durable evidence keys (`evidenceKeys`), in memory
   * with keys generated per boot. Exposed so an operator surface can read
   * which keys are still resolvable. Close it with `evidenceKeySets.close()`.
   */
  evidenceKeySets: EvidenceRetentionStore;
  /**
   * The deployment's receipt-issuer designation, or `undefined` where its
   * Enforcement Scope Statement claims no evidence capability, which is what
   * `config/enforcement-scope.json` does today: no designation, so no receipt
   * verification path.
   */
  receiptIssuerScope?: ReceiptIssuerScope;
  /** The egress gate's OWN evidence store (D32); the agent run's gate writes here
   * so its records join the Activity Log without relocating the store. */
  egressEvidence: EvidenceStore;
  /** Issuer-side evidence (ingestion + Containment Evidence); set only on the
   * auth-server path (the in-process kernel path retains none). */
  issuerEvidence?: IssuerEvidenceStore;
  /**
   * @spec txn-authorization#resource-challenge (#1846): the Transaction
   * Authorization Server's Operation Profile registry, set only on the
   * auth-server path. Exposed so an operator surface can read which contract
   * versions it resolves.
   */
  operationProfiles?: OperationProfileRegistry;
  connectors: Connectors;
  pep: Pep;
  server: McpPaymentsServer;
  transparency: TransparencyService;
  catalog: CatalogProvider;
  bff: ConsoleBff;
  ars: AccessRequestService;
  revokedInstances: Set<string>;
  /**
   * @spec authority-server#mission-join rule 5 (#557) — this deployment's
   * actor records: the delegation edges rule 5 resolves a delegate's current
   * depth from. Deployment STATE, appended at runtime; exposed so an exhibit
   * can record an edge before a delegate joins. Empty, so every delegate join
   * denies until something records one.
   */
  actorRecords: ActorRecords;
  /**
   * @spec authority-server#mission-join (#557) — the MAS-governed HTTP MCP
   * channel: the one route that admits an ORDINARY OAuth credential (no
   * `mission` claim) and joins it against the propagated Mission Reference.
   * Started only when `MAS_JOIN.governed_resources` names this resource, so a
   * deployment governing nothing starts no such listener. The Mission-bound
   * channels are untouched. Close it with `masGovernedChannel.close()`.
   */
  masGovernedChannel?: HttpMcpChannel;
  /**
   * @spec runtime-oauth#token-validation (D315): the HTTP MCP endpoint at the
   * declared resource audience (`url` is exactly `CANONICAL_RESOURCE`),
   * verifying a DPoP proof on every request. Started only for the `as-native`
   * target; Mission-bound only, so it admits no ordinary credential. Close it
   * with `resourceChannel.close()`.
   */
  resourceChannel?: HttpMcpChannel;
  /** The decision channel's mode, as resolved from the option or `MISSION_PDP_MODE`. */
  pdpMode: "co-resident" | "remote";
  /** Trusted operator shutdown/fault-injection seam, never agent-accessible. */
  decisionChannel: { close: () => Promise<void> };
  /**
   * @spec runtime#idempotency (#917): the PDP's Exact claim domain, open
   * single-writer on its configured file for this stack's lifetime. Trusted
   * operator seam: `close()` releases the file (and makes the domain
   * unreachable, so the PDP issues no high-consequence permit after it).
   */
  pdpClaims: IdempotencyClaimDomain;
  /**
   * @spec runtime#idempotency (#918): the PEP's reservation and retention
   * store for keyed reversible writes, open single-writer on its configured
   * file for this stack's lifetime, beside (never inside) the PDP's claims.
   */
  writeReservations: WriteReservationStore;
  /**
   * @spec runtime#evidence (outcome reconciliation) (#1103): the declared
   * reconciler, built from the statement's `outcome_reconciliation`. Returned
   * stopped: the launchers (`pnpm as-native`, `pnpm demo:serve`) start it, and
   * a test runs it with `runOnce()`. Every close path stops it first.
   */
  reconciler: OutcomeReconciler;
  /**
   * @spec #831 C2 (D825): reload the AS kids the stack's consumers trust
   * from `topology.json` as it is now, while serving: the payments
   * resource's pins and the RAS's continuation role. Each consumer replaces
   * its trust atomically, refusing a configuration that would give one key
   * two roles. With no AS, nothing AS-signed is verified, and this does
   * nothing.
   */
  reloadTrust(): void;
  /** The issuer this stack's kernel/tokens use (ISS, or the AS URL). */
  issuer: string;
  viewFor: (missionId: string) => MissionView | undefined;
  /** Register evidence to the transparency log + retain it for the timeline. */
  publishEvidence: (missionId: string, evidenceType: string, evidence: Record<string, unknown>) => Promise<void>;
  /** Install a PEP observer to capture the AuthZEN envelope + PDP decision (demo). */
  onEnforce: (fn: PepDeps["observe"]) => void;
  /** Real-issuance + cross-domain extras; only set when withAuthServer is true. */
  authServer?: AuthServerExtras;
}


/**
 * @spec mission-template#standing-payment-exception, metering#aggregate-bounds
 * (#813, #816, D830 ruling 5, D1122 draft enablement, D1143): `statement`
 * claiming `budget_metering` as `config/standing-payment.json` declares it,
 * each budget's committed Dispatch Policies identified by the `{id, version}`
 * the file names and the `digest` `issuer` computes over the snapshot the file
 * holds. One reviewed configuration produces both this declaration and the
 * Dispatch Policy, so the computed digest is no independent integrity check.
 * A `digest` the file does name is an operator pin: it must equal the
 * computed one, or the composition refuses to start; it is never dropped.
 * Validated as the PDP loads a statement, whether or not the composition
 * publishes the result.
 */
function withStandingPaymentMetering(
  statement: RuntimePosture,
  issuer: string,
  deployment: StandingPaymentDeployment,
): RuntimePosture {
  const { dispatch_policies, budget_metering } = deployment;
  const budgets = budget_metering.budgets.map((budget) => ({
    ...budget,
    policies: budget.policies.map(({ id, version, digest }) => {
      const ref = mintActivationPolicyRef(issuer, dispatch_policies, id, version);
      if (!ref) throw new Error(`config/standing-payment.json declares a budget under Dispatch Policy ${id} version ${version}, which it does not hold`);
      if (digest !== undefined && digest !== ref.digest) {
        throw new Error(
          `config/standing-payment.json pins Dispatch Policy ${id} version ${version} at digest ${digest}, but issuer ${issuer} computes ${ref.digest} over the snapshot the file holds`,
        );
      }
      return ref;
    }),
  }));
  return loadRuntimePosture({
    ...statement,
    claims: [...(statement.claims ?? []), "budget_metering"],
    extensions: { ...statement.extensions, budget_metering: { ...budget_metering, budgets } },
  });
}


export async function composeStack(opts: {
  openfgaUrl: string;
  presharedKey: string;
  caCertPath?: string;
  /**
   * Stand up the real AS provider (buildAuthorizationServer) on an HTTP port and
   * wire the cross-domain RAS + SaaS servers, so a caller can drive real OAuth
   * issuance (PAR -> token) and the ID-JAG leg. The exhibit sets this; the
   * browser and trace surfaces leave it off and use the in-process kernel.
   */
  withAuthServer?: boolean;
  asPort?: number;
  /**
   * @spec mission#approval-authentication (#1320): the port of the upstream
   * Approver login provider the `as-native` target starts. Default: any free
   * port, which the launcher prints.
   */
  approverIdpPort?: number;
  /** Default co-resident; MISSION_PDP_MODE=remote selects a real loopback hop. */
  pdpMode?: "co-resident" | "remote";
  /**
   * @spec runtime#idempotency (#917): the claim domain's file. Defaults to
   * `topology.json` `stores.pdpIdempotencyClaims.file`; a test passes its own
   * so concurrent stacks never contend for one single-writer file.
   */
  claimsFile?: string;
  /**
   * @spec runtime#idempotency (#918): the PEP's write-reservation file.
   * Defaults to `topology.json` `stores.pepWriteReservations.file`; a test
   * passes its own, as for `claimsFile`.
   */
  writeReservationsFile?: string;
  /**
   * @spec runtime-evidence#execution-evidence-object (Retention),
   * runtime#record-integrity (#821): the PEP's evidence retention file.
   * Defaults to a file beside `writeReservationsFile` when a caller names
   * one, so a test's stacks never contend for one single-writer file and a
   * restart on the same reservation file reopens the same evidence;
   * otherwise to `topology.json` `stores.pepEvidenceRetention.file`.
   */
  evidenceRetentionFile?: string;
  /**
   * @spec runtime-evidence#evidence-integrity-signing-keys (#831): the PEP's
   * and the PDP's evidence key files (`initEvidenceKeyFile`). With them every
   * evidence key is the same at every boot, the key sets are published to a
   * durable store beside the retention file, and a record an earlier boot
   * signed still verifies. Absent, the keys are generated per boot.
   * `pnpm as-native` and `pnpm demo:serve` set it from
   * `MISSION_PEP_EVIDENCE_KEYS` and `MISSION_PDP_EVIDENCE_KEYS`
   * (`evidenceKeysFromEnv`).
   */
  evidenceKeys?: { pep: string; pdp: string };
  /**
   * @spec runtime#input-resource-policy (#828): attach to a configured
   * Resource-policy store, or bootstrap a development one. No default
   * (./resource-policy-store.ts).
   */
  resourcePolicyStore: ResourcePolicyStore;
  /**
   * D284, D315: `as-native` assembles #253's first runtime target. It implies
   * `withAuthServer`, builds the AS with exactly {@link AS_NATIVE_CAPABILITIES}
   * (D332), mounts no MAS join route on the payments resource, and serves the
   * HTTP MCP transport at the declared resource audience with DPoP verified on
   * every request. Absent: the shared demo composition, unchanged.
   */
  target?: "as-native";
  /**
   * @spec mission-base#management (W2 slice 6, D1441 D): under the
   * `as-native` target, the record operator's HTTP Basic secret, at least 32
   * characters. Absent, the composition generates one; the launcher always
   * gives it (`MISSION_RECORD_OPERATOR_SECRET`). The shared composition
   * always generates its own.
   */
  recordOperatorSecret?: string;
  /**
   * @spec request-provenance#capture, request-provenance#verification (#939
   * slice 2b-2, D1221): under the `as-native` target only, start the demo
   * request intake (`request-intake.ts`) and enable the AS's
   * `mission-request-provenance` evidence type together, so neither half
   * runs without the other. The intake starts first, signing for this AS's
   * issuer; the upstream provider starts inside its registration, hosting
   * the originator Alice beside the Approver Bob, with the intake registered
   * as a further client and `amr` issued; and the AS trusts exactly
   * `intake.signer()` under the bounds `config/request-provenance.json`
   * declares, which also set the intake's assertion lifetime and maximum
   * capture age, so the two halves cannot drift. The type is accepted, not
   * required of any client. The shipped file stays `enabled: false`. The
   * type's replay store is the AS's default, on the kernel's database, so
   * with a file-backed kernel store (`kernelStore`) its pairs and acceptance
   * records are kept in that file across restarts (D1119 Q5, #1963).
   * `pnpm as-native` sets it from `MISSION_REQUEST_INTAKE=1`. Absent: the
   * target is unchanged.
   */
  requestIntake?: boolean;
  /**
   * @spec #831: the AS's signing keys: a key ring (durable across restarts)
   * or keys generated at this boot. Absent: generated at this boot, as tests
   * and the demos run. `pnpm as-native` sets it from its environment
   * (`signingKeysFromEnv`).
   */
  signingKeys?: SigningKeySource;
  /**
   * @spec #250: the kernel's file, kept across restarts (the AS's OPT-IN
   * single-writer store). Absent: the kernel is in memory. `pnpm as-native`
   * sets it from `MISSION_KERNEL_STORE` (`kernelStoreFromEnv`), which requires
   * a key ring. The composition creates the file's directory; whoever
   * composed the stack closes the kernel (`DemoStack.kernel.close()`).
   */
  kernelStore?: KernelStoreConfig;
  /**
   * @spec #1767 (D901): the RAS's durable redemption store, kept across
   * restarts. Absent: its single-use claims are in memory. `pnpm as-native`
   * sets it from `MISSION_RAS_REDEMPTIONS` (`rasRedemptionsFromEnv`), which a
   * key ring requires, and refuses a missing or uninitialized store before
   * anything connects. The file is created once by `pnpm ras-redemptions
   * init`, never here: a store the RAS cannot open refuses composition,
   * releasing what it opened. Whoever composed the stack closes it
   * (`DemoStack.authServer.ras.close()`).
   */
  rasRedemptions?: { file: string };
  /**
   * @spec runtime#boundary-identifier-change (#853 review): the Enforcement
   * Scope Statement this stack runs under, validated by `loadRuntimePosture`.
   * Absent: the published one (`config/enforcement-scope.json`); in the
   * shared composition with the AS, that statement claiming the
   * `budget_metering` of `config/standing-payment.json` (D1122). One value
   * feeds the boundary context, the PDP's claim domain, the reconciler and
   * the statement the resource publishes, so a declared change reaches every
   * consumer together. A test supplies a statement that declares a change of
   * boundary identifier.
   */
  statement?: RuntimePosture;
  /**
   * TEST FIXTURE ONLY (D332); `pnpm as-native` never sets it. Under the
   * `as-native` target, also enable `dev-token` and dev ordinary issuance, so
   * a negative test can mint the ordinary credential a baseline Join would
   * present. A composition with this on is not the target's capability set,
   * and nothing it shows bears on the target's enabled capabilities. The
   * shared demo composition serves that route regardless.
   */
  testOrdinaryTokenMinting?: boolean;
  /**
   * TEST FIXTURE ONLY (#813, D830); no launcher sets it. The shared
   * composition with the AS (`withAuthServer`) enables the AS's opt-in
   * `standing-payment-dispatch` capability with the Dispatch Policies of
   * `config/standing-payment.json` (D1122 draft enablement); this fixture
   * registers these Dispatch Policies in their place, so a test can consent
   * to and dispatch a standing payment under its own terms; with `statement`
   * supplied too, the file is not read. The composition refuses to start
   * unless `statement` declares each designating policy's budget under the
   * Exact profile. The `as-native` target refuses it.
   */
  testStandingPaymentDispatch?: { dispatchPolicies: DispatchPolicies };
  /**
   * @spec authority-server#mission-join (#557): the resources this deployment's
   * MAS join governs. Defaults to `config/mas-join.json` `governed_resources`,
   * less the payments resource under the `as-native` target.
   */
  masGovernedResources?: readonly string[];
  /**
   * @spec authority-server#mission-join, authority-server#mapping-contract
   * (#557, #818): this deployment's MAS join policy and its declared mapping
   * contract. Defaults to the shipped `config/mas-join.json`; a policy that
   * declares no contract cannot mount a join route.
   */
  masJoinPolicy?: MasJoinPolicy;
  /**
   * @spec discharge#discharge-authority (#1144): the policy resolving a
   * `terminal_when` condition's `discharge_authority`, given to the AS and the
   * kernel. The shipped demo registers none, so its Missions carry no
   * completion condition; a composition that registers one gets the discharge
   * operation and, through `viewFor`, the PDP's point-of-use refusal.
   */
  dischargeAuthority?: DischargeAuthorityPolicy;
}): Promise<DemoStack> {
  const approverLogin = recordApproverLogin({ sub: "bob", acr: "mfa" });
  const asNative = opts.target === "as-native";
  // #813: the standing-payment fixture is the shared composition's only.
  if (opts.testStandingPaymentDispatch && (asNative || !opts.withAuthServer)) {
    throw new Error("testStandingPaymentDispatch needs withAuthServer, and the as-native target refuses it");
  }
  // #939 slice 2b-2 (D1221): the request intake composes in as-native only.
  if (opts.requestIntake && !asNative) {
    throw new Error("requestIntake composes the demo request intake with the as-native target only (D1221)");
  }
  // @spec mission-template#standing-payment-exception, metering#aggregate-bounds
  // (#813, #816, D830, D1122 draft enablement, D1143): the shared composition
  // with the AS, and only it, enables standing-payment dispatch. It reads
  // config/standing-payment.json here, when it is composed, so no other
  // deployment requires the file. Every check on the file runs whenever it is
  // read, whether or not a statement is supplied: a missing or invalid file, a
  // declaration the PDP would not load, a pin that does not match, or a
  // designating policy whose budget the file's declaration does not meter
  // refuses before anything listens or connects. Its Dispatch Policies are
  // registered (the test fixture's in their place), and unless a statement is
  // supplied the published one claims budget_metering as the file declares
  // it, for this AS's issuer; a supplied statement replaces only what is
  // published. The as-native target never does (D830): its capability set and
  // statement stay as published.
  let baseStatement: RuntimePosture = opts.statement ?? RUNTIME_POSTURE;
  let standingPaymentPolicies: DispatchPolicies | undefined;
  if (opts.withAuthServer && !asNative) {
    const asUrl = `http://localhost:${opts.asPort ?? TOPOLOGY.ports.as}`;
    // TEST FIXTURE ONLY: a test supplying both its own Dispatch Policies and
    // its own statement (the e2e case) uses nothing from the file, so the file
    // is not read. This is the one composition that skips it.
    const fixtureOnly = opts.testStandingPaymentDispatch !== undefined && opts.statement !== undefined;
    const deployment = fixtureOnly ? undefined : loadStandingPaymentDeployment();
    if (deployment) {
      const declared = withStandingPaymentMetering(RUNTIME_POSTURE, asUrl, deployment);
      assertStandingPaymentExactProfile(asUrl, deployment.dispatch_policies, declared);
      if (opts.statement === undefined) baseStatement = declared;
    }
    standingPaymentPolicies = opts.testStandingPaymentDispatch?.dispatchPolicies ?? deployment?.dispatch_policies;
    if (standingPaymentPolicies) assertStandingPaymentExactProfile(asUrl, standingPaymentPolicies, baseStatement);
  }
  // @spec #831 (D901): durable evidence key files load first, each as its own
  // holder's, so a missing, mismatched or unreadable file refuses before
  // anything listens or connects, and nothing is left open to release.
  const durableEvidence = opts.evidenceKeys
    ? { pep: loadEvidenceKeyFile(opts.evidenceKeys.pep, "pep"), pdp: loadEvidenceKeyFile(opts.evidenceKeys.pdp, "pdp") }
    : undefined;
  const masJoin = opts.masJoinPolicy ?? MAS_JOIN;
  const masGovernedResources =
    opts.masGovernedResources ??
    (asNative ? masJoin.governed_resources.filter((r) => r !== CANONICAL_RESOURCE) : masJoin.governed_resources);
  // D315: the as-native target excludes the MAS route (#818 owns it), so a
  // configuration that would still mount it on the payments resource fails
  // startup here, before anything connects or listens.
  if (asNative && masGovernedResources.includes(CANONICAL_RESOURCE)) {
    throw new Error(`the as-native target mounts no MAS join route, but ${CANONICAL_RESOURCE} is configured governed (D315)`);
  }
  // @spec authority-server#mapping-contract (#818): "Every deployment
  // documents the mapping contract its joins apply", so a composition that
  // would mount a join route without a declared one fails startup here too.
  if (masGovernedResources.includes(CANONICAL_RESOURCE) && masJoin.mapping_contract === undefined) {
    throw new Error(
      `${CANONICAL_RESOURCE} is configured governed, but config/mas-join.json declares no mapping contract for its join (authority-server#mapping-contract)`,
    );
  }
  const mode = opts.pdpMode ?? process.env.MISSION_PDP_MODE ?? "co-resident";
  if (mode !== "co-resident" && mode !== "remote") throw new Error("MISSION_PDP_MODE must be co-resident or remote");
  const conn = await openResourcePolicyStore(
    { apiUrl: opts.openfgaUrl, presharedKey: opts.presharedKey, ...(opts.caCertPath ? { caCertPath: opts.caCertPath } : {}) },
    opts.resourcePolicyStore,
  );
  const fga = conn.fga;
  const modelId = conn.modelId;

  // The Access Request Service adjudicates JIT approvals. Created BEFORE the
  // authorization server so the SAME instance is shared: the AS transaction
  // endpoint opens AROP tasks on it (openForTxn) while the console-bff and demo
  // adjudicate them (D37). The AS-vouched txn path carries no PDP denial-binding
  // to verify, so pdpJwks is empty.
  const { AccessRequestService } = await import("@mission/access-request");
  const arsKeys = await generateKeyPair("ES256", { extractable: true });
  const ars = new AccessRequestService({
    pdpJwks: { keys: [] },
    approvalKey: arsKeys.privateKey,
    approvalKid: "ars",
    // ARAP: the ARS's own identity as approval-state issuer (stable across both
    // modes), audienced to the PDP that re-evaluates the approval.
    issuer: new URL(TOPOLOGY.endpoints.arsIntake).origin,
    approvalAudience: TOPOLOGY.issuers.pdp,
    approvalTtlSeconds: TOPOLOGY.ttls.approvalSeconds,
  });

  // AROP Transaction Challenge wiring, set only on the auth-server path (where a
  // real /transaction endpoint exists): the RS-side challenge signer (rs-txn),
  // and the AS txn public JWKS + issuer the RS validates a presented txn-token
  // against.
  let challengeSigner: PepDeps["challengeSigner"];
  // @spec #831 C2: with the auth server, the RS holds the AS's keys through
  // its jwks_uri (IssuerKeys) rather than a snapshot taken at assembly.
  let serverJwksUri: string | undefined;
  let rsAsIssuer: string | undefined;
  // @spec txn-authorization#two-phase-expiry — the resource's PUBLISHED
  // txn-challenge key material: served over real HTTP at the resource's
  // `txn_challenge_jwks_uri`, which is where (and only where) the TAS resolves
  // this issuer's keys from.
  let txnChallengePublication: NonNullable<
    ConstructorParameters<typeof McpPaymentsServer>[0]["txnChallenge"]
  > | undefined;
  let metadataServer: ResourceMetadataServer | undefined;

  // Kernel + token-issuer + the RS's token-verification JWKS differ by mode:
  // with the auth server, the real provider owns the kernel and signs tokens;
  // without it, an in-process kernel backs the TokenFacts-driven surfaces.
  let kernel: MissionKernel;
  let issuer: string;
  let serverJwks: { keys: Record<string, unknown>[] };
  // @spec runtime-oauth#token-validation (#825, D312): the kids this
  // resource trusts for each token class, from the shipped topology.
  let rsKeyRoles: KeyRoles;
  let authServer: AuthServerExtras | undefined;
  // Issuer-side evidence store; present only on the auth-server path (the real
  // provider retains ingestion + Containment Evidence there). Exposed so the
  // Activity Log join can read it (BuiltAs.issuerEvidence).
  let issuerEvidenceStore: IssuerEvidenceStore | undefined;
  // @spec txn-authorization#resource-challenge (#1846): the Transaction
  // Authorization Server's Operation Profile registry; present only on the
  // auth-server path, where the TAS runs.
  let operationProfiles: OperationProfileRegistry | undefined;
  // Resolved after the RS is constructed; the discovery listener reads it
  // lazily because the resource's own metadata names that listener's origin.
  let paymentsServerRef: McpPaymentsServer | undefined;
  // @spec #831 C2: the RAS's hold on the AS's continuation keys, reloadable.
  let rasContinuationKeys: IssuerKeys | undefined;
  // @spec mission-template#standing-payment-exception, metering#aggregate-bounds
  // (#813, #816, D830 ruling 7, D877): the AS's read port onto the budget
  // counters in the co-resident PDP's claim domain, wired only where the
  // standing-payment capability is on. The AS is built before the claim domain
  // opens, so the port reads through this reference and refuses (the
  // approval with it) until the domain is open.
  let budgetCounterDomain: IdempotencyClaimDomain | undefined;
  const budgetExposure: BudgetExposurePort = {
    read: (key) => {
      if (!budgetCounterDomain) throw new Error("the PDP claim domain is not open");
      const id =
        key.counter_scope === "standing_consent"
          ? budgetCounterId("standing_consent", { owner: key.owner, budget_id: key.budget_id })
          : budgetCounterId("mission", { issuer: key.issuer, mission_id: key.mission_id });
      const state = budgetCounterDomain.budgetCounter(id);
      return state && { reserved: state.reserved, held: state.held, committed: state.committed };
    },
  };

  if (opts.withAuthServer || asNative) {
    const asPort = opts.asPort ?? TOPOLOGY.ports.as;
    const asUrl = `http://localhost:${asPort}`;
    // The RS's txn-challenge signing key (rs-txn); the AS is configured with its
    // public half so POST /transaction validates challenges from this RS, and
    // opens the AROP task on the SAME ars this stack adjudicates against.
    const rsTxnKey = TOPOLOGY.keys.rsTxn;
    const rsTxnKeys = await generateKeyPair(rsTxnKey.alg, { extractable: true });
    const rsTxnPub = { ...(await exportJWK(rsTxnKeys.publicKey)), kid: rsTxnKey.kid, alg: rsTxnKey.alg };
    // @spec txn-authorization#two-phase-expiry — the resource publishes its
    // challenge-signing keys at `txn_challenge_jwks_uri` and the TAS resolves
    // them THERE over a real fetch. The listener comes up first so its origin
    // can be baked into the URI the resource publishes and the AS resolves.
    const txnTopo = TOPOLOGY.txnChallenge.payments;
    metadataServer = await startResourceMetadataServer(() => paymentsServerRef);
    // A failed construction releases every listener it already opened (the
    // discovery listener and, under `as-native`, the upstream Approver login
    // provider and, under `requestIntake`, the request intake) and, with a
    // kernel file, the kernel (#250): the caller never receives the stack
    // that would close them (#1320).
    let approverIdp: ApproverIdp | undefined;
    let requestIntake: RequestIntakeService | undefined;
    const releaseConstruction = async (built?: { kernel: MissionKernel }): Promise<void> => {
      await metadataServer?.close();
      await requestIntake?.close();
      await approverIdp?.close();
      if (opts.kernelStore) built?.kernel.close();
    };
    const constructing = async <T>(step: () => T | Promise<T>): Promise<T> => {
      try {
        return await step();
      } catch (err) {
        await releaseConstruction();
        throw err;
      }
    };
    txnChallengePublication = {
      jwksUri: `${metadataServer.origin}${txnTopo.jwksPath}`,
      jwksPath: txnTopo.jwksPath,
      signingAlgValuesSupported: txnTopo.signingAlgValuesSupported,
      jwks: { keys: [rsTxnPub as never] },
    };
    const challengeIssuers: ChallengeIssuers = new Map([
      [
        CANONICAL_RESOURCE,
        {
          jwks: createRemoteJWKSet(new URL(txnChallengePublication.jwksUri)),
          algs: txnTopo.signingAlgValuesSupported,
        },
      ],
    ]);
    const approverServiceToken = crypto.randomUUID();
    const operatorServiceToken = crypto.randomUUID();
    const approvalSessions = new ApprovalSessionStore();
    // @spec mission#approval-authentication (#1320, D496): the as-native
    // target's Approver logs in through an upstream OpenID Provider, a party
    // of its own on its own port. Its account for Bob has a subject of its
    // own, mapped here, issuer-qualified, to the local Approver `bob`; Bob's
    // password and device are generated at this boot and held only by the
    // trusted console.
    const approverUsername = USERS.find((u) => u.sub === "bob")?.email ?? "bob";
    const approverIdpOptions = {
      redirectUri: `${asUrl}${APPROVER_LOGIN_CALLBACK_PATH}`,
      accounts: [{ sub: "idp-bob", username: approverUsername }],
      ...(opts.approverIdpPort !== undefined ? { port: opts.approverIdpPort } : {}),
    };
    // @spec request-provenance#capture (#939 slice 2b-2, D1221): with the
    // request intake, the intake starts first, for this AS's issuer, and the
    // provider starts inside its registration. The provider also hosts the
    // originator Alice, an account of her own and no Approver, registers the
    // intake as a client of its own and issues `amr`. The intake's assertion
    // lifetime and maximum capture age are the AS's declared bounds.
    const originatorUsername = USERS.find((u) => u.sub === "alice")?.email ?? "alice";
    const originatorSub = "idp-alice";
    const provenanceBounds = REQUEST_PROVENANCE_CONFIG;
    if (asNative && opts.requestIntake) {
      requestIntake = await constructing(() =>
        startRequestIntake({
          audience: asUrl,
          presenter: { client_id: "ap-agent" },
          assertionLifetimeSeconds: provenanceBounds.max_assertion_lifetime_seconds,
          maxCaptureAgeSeconds: provenanceBounds.max_capture_age_seconds,
          originatorIdp: async (redirectUri) => {
            const provider = await startApproverIdp({
              ...approverIdpOptions,
              accounts: [...approverIdpOptions.accounts, { sub: originatorSub, username: originatorUsername }],
              clients: [{ clientId: REQUEST_INTAKE_CLIENT_ID, redirectUri }],
              idTokenAmr: true,
            });
            approverIdp = provider;
            const credentials = provider.clients.get(REQUEST_INTAKE_CLIENT_ID);
            if (!credentials) throw new Error("the provider did not register the request intake");
            return { issuer: provider.issuer, ...credentials, originators: [originatorSub], acrValues: ["mfa"] };
          },
        }),
      );
    } else if (asNative) {
      approverIdp = await constructing(() => startApproverIdp(approverIdpOptions));
    }
    const approverAccount = approverIdp?.accounts.get(approverUsername);
    const originatorAccount = requestIntake ? approverIdp?.accounts.get(originatorUsername) : undefined;
    // D332: the as-native target's AS runs exactly AS_NATIVE_CAPABILITIES,
    // plus `dev-token` only under the test fixture. The shared demo passes the
    // full reference assembly plus the opt-in `standing-payment-dispatch`
    // (D1122 draft enablement).
    const ordinaryMinting = !asNative || opts.testOrdinaryTokenMinting === true;
    const capabilities: ReadonlySet<ProviderCapability> | undefined = asNative
      ? ordinaryMinting
        ? new Set<ProviderCapability>([...AS_NATIVE_CAPABILITIES, "dev-token"])
        : AS_NATIVE_CAPABILITIES
      : standingPaymentPolicies
        ? new Set<ProviderCapability>([...ALL_PROVIDER_CAPABILITIES, "standing-payment-dispatch"])
        : undefined;
    // The payments TAS, one definition with the separated AS's (#1101); its
    // fresh decision reads this AS's kernel through `viewFor`.
    const transactionAuthorization = paymentsTransactionAuthorization({ challengeIssuers, ars, viewFor: (missionId) => viewFor(missionId) });
    operationProfiles = transactionAuthorization.operationProfiles;
    // The as-native target serves no Lifecycle endpoint (W2 slice 6), so it
    // registers no Lifecycle console.
    const lifecycleConsole = asNative ? undefined : await constructing(() => newLifecycleConsole());
    // @spec mission-base#management (W2 route retirement, D1441 B; slice 6,
    // D1441 F): each composition adopts the record policy whole. `ap-agent`,
    // whose registration already lists client_credentials, reads its own
    // Missions; one operator ends them. docs/record-policy-migration.md
    // records what the policy changes in each.
    if (opts.recordOperatorSecret !== undefined && (!asNative || opts.recordOperatorSecret.length < 32)) {
      throw new Error("recordOperatorSecret is given only under the as-native target, at least 32 characters");
    }
    const recordOperator = asNative
      ? { id: "as-native-record-operator", secret: opts.recordOperatorSecret ?? randomBytes(32).toString("base64url") }
      : { id: "demo-record-operator", secret: randomBytes(32).toString("base64url") };
    const kernelStore = opts.kernelStore;
    if (kernelStore) await constructing(() => mkdirSync(dirname(kernelStore.file), { recursive: true }));
    const as = await constructing(() => buildAuthorizationServer({
      issuer: asUrl,
      allowHeadlessAdjudication: true,
      approvalSessions,
      ...(approverIdp
        ? {
            approverLogin: {
              // The demo's provider listens on a loopback address (D1478).
              allowLoopbackHttp: true,
              issuer: approverIdp.issuer,
              clientId: approverIdp.client.clientId,
              clientSecret: approverIdp.client.clientSecret,
              idTokenSigningAlgs: ["ES256"],
              identities: [{ iss: approverIdp.issuer, sub: "idp-bob", approver: "bob" }],
              acrValues: ["mfa"],
            },
          }
        : {}),
      // @spec status#lifecycle-authorization: one dedicated lifecycle console
      // holds the lifecycle grant; no other client does.
      ...(lifecycleConsole ? { lifecycleClients: [lifecycleConsole.registration] } : {}),
      missionRecords: { clients: [{ id: "ap-agent", scopes: ["mission:read"] }], operators: [{ ...recordOperator, owners: ["ap-agent"] }] },
      serviceTokenPrincipals: {
        [operatorServiceToken]: { principal_id: "svc:operator-console", scopes: [] },
        [approverServiceToken]: { principal_id: "svc:approver-console", scopes: [MISSION_APPROVAL_SCOPE],
          approver: { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) } },
      },
      ...(capabilities ? { capabilities } : {}),
      ...(standingPaymentPolicies ? { dispatchPolicies: standingPaymentPolicies, budgetExposure } : {}),
      // @spec mission-template#standing-payment-exception (#813, #816): the
      // statement this stack's PDP meters under, which the AS reads under the
      // standing-payment capability alone.
      enforcementScopeStatement: baseStatement,
      ...(opts.signingKeys ? { signingKeys: opts.signingKeys } : {}),
      ...(opts.kernelStore ? { kernelStore: opts.kernelStore } : {}),
      // @spec request-provenance#verification (#939 slice 2b-2, D1221): the
      // type enabled with the intake, trusting its one signer under the
      // shipped file's declared bounds, through the same validation as the
      // file. Accepted, not required. No store is passed: the AS keeps the
      // replay pairs on its kernel's database, in the kernel's file where
      // there is one (D1119 Q5, #1963). A failed construction releases the
      // intake too.
      ...(requestIntake
        ? {
            requestProvenance: {
              config: parseRequestProvenanceConfig({
                enabled: true,
                clock_skew_seconds: provenanceBounds.clock_skew_seconds,
                max_assertion_lifetime_seconds: provenanceBounds.max_assertion_lifetime_seconds,
                max_capture_age_seconds: provenanceBounds.max_capture_age_seconds,
                signers: [requestIntake.signer()],
              }),
            },
          }
        : {}),
      ...(opts.dischargeAuthority ? { dischargeAuthority: opts.dischargeAuthority } : {}),
      // @spec authority-server#mission-join (#557) — the demo's MAS-governed
      // route acts under an ORDINARY OAuth credential, and no other path in
      // this deployment mints one. The AS itself is unchanged by the Join;
      // this only gives the demo a plain token to present. The as-native
      // target mounts no such route and mints none (D332).
      devOrdinaryIssuance: ordinaryMinting,
      transactionAuthorization,
    }));
    // #1326, #1349: what this boot revoked from a kernel written before #1340.
    for (const n of startupRemediationNotices(as.startupRemediation)) {
      (n.level === "warn" ? console.warn : console.log)(`${n.message}: ${JSON.stringify(n.detail)}`);
    }
    const asServer = as.provider.listen(asPort);
    // A port already in use refuses startup here, releasing what construction
    // opened, rather than surfacing as an unhandled error event. @spec #250:
    // a kernel kept in a file is released too.
    try {
      await new Promise<void>((resolve, reject) => {
        asServer.once("listening", () => resolve());
        asServer.once("error", reject);
      });
    } catch (err) {
      await releaseConstruction(as);
      throw err;
    }
    kernel = as.kernel;
    issuer = asUrl;
    issuerEvidenceStore = as.issuerEvidence;
    // @spec #831 C2: the RS verifies real tokens under the AS's jwks_uri,
    // held through IssuerKeys: the trusted kids of each role only, refreshed
    // within the freshness the AS declares (the as-txn key is published
    // there too), so an AS key rotation is followed without a restart.
    serverJwksUri = `${asUrl}/jwks`;
    serverJwks = { keys: [] };
    challengeSigner = {
      sign: rsTxnKeys.privateKey,
      kid: rsTxnKey.kid,
      alg: rsTxnKey.alg,
      asIssuer: asUrl,
      lifetimeSeconds: txnTopo.challengeLifetimeSeconds,
    };
    rsAsIssuer = asUrl;
    // Access tokens verify only under the AS token key and transaction
    // tokens only under its txn key, though both come from one JWKS. The
    // AS issues no attenuation roots, so that class is refused here. Each
    // role's kids are the ones the topology's consumers trust (#831 C2).
    rsKeyRoles = {
      accessToken: trustedKids(TOPOLOGY.keys.asToken),
      attenuationRoot: [],
      transactionToken: trustedKids(TOPOLOGY.keys.asTxn),
    };

    // Cross-domain (M9): a dedicated ES256 grant key the RAS trusts under the AS
    // issuer (the AS's own token key is RS256 and not exposed; this mirrors the
    // separated-key-purpose design, D39). RAS mints a local token; SaaS enforces
    // from that token alone (token-only PEP, no PDP).
    const crossDomainKey = TOPOLOGY.keys.crossDomain;
    const rasTokenKey = TOPOLOGY.keys.rasToken;
    const saasResource = TOPOLOGY.resources.saas;
    const xdKeys = await generateKeyPair(crossDomainKey.alg, { extractable: true });
    const xdPub = { ...(await exportJWK(xdKeys.publicKey)), kid: crossDomainKey.kid, alg: crossDomainKey.alg };
    const rasKeys = await generateKeyPair(rasTokenKey.alg, { extractable: true });
    const rasPub = { ...(await exportJWK(rasKeys.publicKey)), kid: rasTokenKey.kid, alg: rasTokenKey.alg };
    // @spec id-continuation-assertion — the continuation ID-JAG is signed by the
    // dedicated as-continuation key the AS publishes on its jwks_uri. The RAS
    // trusts it under the AS issuer too, so a continuation ID-JAG redeems into a
    // local token (D39 per-purpose keys). @spec #831 C2: held through IssuerKeys
    // (the trusted continuation kids only), beside the stack's own cross-domain
    // key: a grant naming the cross-domain kid resolves locally, and any other
    // kid resolves only through the AS's continuation role, never falling back.
    const asContinuationKey = TOPOLOGY.keys.asContinuation;
    rasContinuationKeys = new IssuerKeys({
      jwksUri: `${asUrl}/jwks`,
      roles: { continuation: { kids: trustedKids(asContinuationKey), algs: [asContinuationKey.alg] } },
    });
    const asContinuationKeys = rasContinuationKeys.resolver("continuation");
    const rasAnchorKey = composedTrustAnchor([xdPub as never], asContinuationKeys);
    const saas = new SaasMcpServer({
      rasIssuer: RAS_ISS,
      rasJwks: { keys: [rasPub as never] },
      // @spec mission#rs-requirements item 6 (#1503): the originating Mission
      // Issuer the RAS below trusts, and the only `mission.issuer` SaaS accepts.
      trustedMissionIssuers: [asUrl],
      resource: saasResource,
    });
    // @spec resource-access#resource-access-type (#1266): the RAS emits for
    // the SaaS resource only the constraints keys its metadata advertises.
    const saasConstraints = saas.protectedResourceMetadata().mission_constraints_supported;
    if (!Array.isArray(saasConstraints) || !saasConstraints.every((k) => typeof k === "string")) {
      throw new Error("SaaS protected resource metadata is missing mission_constraints_supported");
    }
    // A RAS that cannot open its redemption store (missing, uninitialized or
    // held) releases the AS listener and what construction opened, as a
    // failed listen does.
    let ras: ResourceAuthorizationServer;
    try {
      ras = new ResourceAuthorizationServer({
        authorizeRelease: (issuer, id) => kernel.gateActive(id).issuer === issuer,
        localCeiling: RAS_LOCAL_POLICY.ceiling,
        localPolicyVersion: RAS_LOCAL_POLICY.policy_version,
        issuer: RAS_ISS,
        trustedIssuers: { [asUrl]: { resolveKey: rasAnchorKey } },
        signKey: rasKeys.privateKey,
        signKid: rasTokenKey.kid,
        localTokenTtlSeconds: TOPOLOGY.ttls.rasLocalTokenSeconds,
        localTokenAudience: saasResource,
        // @spec cross-domain#validation-at-resource-as (S-12): no client is
        // known at boot (the demo agent's DPoP key is generated per session,
        // exhibit.ts); it is onboarded via ras.registerClient() once that key
        // exists, before any cross-domain redemption is attempted.
        registeredClients: {},
        // @spec cross-domain#origin-principal-mapping, #dual-axis (#539): the
        // demo's ID-JAG grants are all base grants over the mission subject
        // { iss: ISS, sub: "alice" } (this AS is its own issuer, so the
        // grant's own (iss, sub) and mission.subject co-resolve via this one
        // entry). Entitlement is this deployment's own local source (the demo
        // runs no separate entitlement service).
        mapping: {
          id: "demo-ras-mapping",
          version: "v1",
          entries: [
            {
              origin: { iss: asUrl, sub: "alice" },
              local_sub: "alice-ledgercloud",
              observed_at: "2020-01-01T00:00:00Z",
              valid_until: "2099-01-01T00:00:00Z",
            },
          ],
        },
        // @spec cross-domain#dual-axis (#744): the action- and resource-scoped
        // grain of the same observation. Alice is a currently entitled
        // LedgerCloud account, entitled to read vendors but NOT to write the
        // journal, mirroring the draft's own worked example (invoices.read
        // entitled, journal-entries.write not). The delegated grant carries
        // both actions, so redemption narrows to the entitled subset rather
        // than refusing: the minted local token carries ledger:vendor.read
        // alone, and the SaaS PEP refuses a journal write presented with it.
        entitlement: {
          resolve: async () => ({
            entitled: true,
            observed_at: new Date().toISOString(),
            authority: [{ resource: saasResource, actions: ["ledger:vendor.read"] }],
          }),
        },
        entitlementStalenessBoundSeconds: 86_400,
        resourceConstraintsSupported: { [saasResource]: saasConstraints as string[] },
      ...(opts.rasRedemptions ? { redemptions: opts.rasRedemptions } : {}),
      });
    } catch (err) {
      asServer.closeAllConnections();
      await new Promise<void>((resolve) => asServer.close(() => resolve()));
      await releaseConstruction(as);
      throw err;
    }
    const resourceToAs = (r: string) => (r === saasResource ? RAS_ISS : asUrl);
    authServer = {
      asUrl,
      agentClientJwk: as.agentClientJwk,
      childClientJwk: as.childClientJwk,
      approverServiceToken,
      operatorServiceToken,
      approverConsole: approverAccount
        ? { upstream: { account: approverAccount, secondFactor: "code" } }
        : { sessions: approvalSessions, login: approverLogin },
      ...(approverIdp ? { approverProvider: { issuer: approverIdp.issuer, logins: approverIdp.logins } } : {}),
      ...(requestIntake && originatorAccount ? { requestIntake: { service: requestIntake, originator: originatorAccount } } : {}),
      ...(lifecycleConsole ? { lifecycleConsole: lifecycleConsole.credentials } : {}),
      recordOperator,
      deferrals: as.deferrals,
      ras,
      saas,
      rasIssuer: RAS_ISS,
      saasResource,
      protectedEventSources: as.protectedEventSources,
      // @spec cross-domain#cross-domain-grant (#1166, D510): the grant names
      // the requesting client's registration at the target Resource AS,
      // resolved from the destination-scoped mapping (config/topology.json
      // crossDomainClients); a missing or ambiguous mapping throws
      // DestinationClientUnresolvedError (invalid_target) and never falls back
      // to the agent's client_id here. The reference has no HTTP surface for
      // this base exchange; the demo calls it directly.
      issueCrossDomainGrant: (missionId, cnfJkt) =>
        issueCrossDomainGrant(kernel, xdKeys.privateKey, crossDomainKey.kid, {
          missionId,
          targetAs: RAS_ISS,
          clientId: resolveDestinationClientId(TOPOLOGY.crossDomainClients, "ap-agent", RAS_ISS),
          cnfJkt,
          resourceToAs,
        }),
      closeAuthServer: async () => {
        // Idle keep-alive sockets would hold the close open; drop them so the
        // promise resolves once both ports are released.
        asServer.closeAllConnections();
        await Promise.all([
          new Promise<void>((resolve) => asServer.close(() => resolve())),
          metadataServer?.close(),
          requestIntake?.close(),
          approverIdp?.close(),
        ]);
      },
      ...(as.capabilities ? { capabilities: as.capabilities } : {}),
      servedCapabilities: as.servedCapabilities,
      devOrdinaryIssuance: as.devOrdinaryIssuance,
      signingKeyMode: as.signingKeyMode,
    };
  } else {
    const asKeys = await generateKeyPair(TOPOLOGY.keys.asStatus.alg, { extractable: true });
    // @spec mission#authority-sources — the same shipped catalog the wired AS
    // runs with: the kernel takes one REQUIRED catalog on every path, so the
    // no-AS-server composition cannot approve against an invented source.
    kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      containmentPolicy: CONTAINMENT_POLICY as never,
      authoritySourceCatalog: AUTHORITY_SOURCES as never,
      statusKey: asKeys.privateKey,
      statusKid: TOPOLOGY.keys.asStatus.kid,
      ...(opts.dischargeAuthority ? { dischargeAuthority: opts.dischargeAuthority } : {}),
    });
    issuer = ISS;
    serverJwks = { keys: [] };
    // No AS, so no AS-signed token is verified on this path.
    rsKeyRoles = { accessToken: [], attenuationRoot: [], transactionToken: [] };
  }

  // The PDP's view of a mission (in a real deployment fetched from AS/Status).
  // Exposed on ComposedStack for inspection (agent-run.ts's kill-switch poll);
  // callers that need a PDP decision use `loadView` below instead, which pairs
  // this with the freshness of the read.
  // The committed record's projection, containment and discharge deltas
  // included, shared with the MAS pilot (`kernel-mission-view.ts`).
  const viewFor = (missionId: string): MissionView | undefined => kernelMissionView(kernel, missionId);

  // @spec runtime#state-freshness, authzen#context-audience-freshness: this
  // deployment's trusted state source is the one config/enforcement-scope.json
  // publishes ("kernel-committed load_view"): `loadView`'s own synchronous
  // live read of the kernel via `viewFor`, placed with the PEP
  // (`state_source.placement: "pep"`). The PEP supplies that read as
  // `context.mission_state_observation`; the PDP accepts it because the
  // declared placement says the authenticated PEP supplies state from this
  // source, never because the request names a source.
  //
  // The loader pairs `viewFor`'s live read with the observation of THIS read.
  // `viewFor` is synchronous with no caching layer, so this call's own
  // wall-clock time is the honest `freshness_at` in `fresh` mode -- the
  // loader asserts it, and the PEP only ever propagates what it asserts,
  // never re-stamping its own clock (Finding 1).
  const loadView = (ref: MissionReference): LoadedView | undefined => {
    const view = kernelMissionViewFor(kernel, ref);
    if (!view) return undefined;
    return {
      view,
      observation: { state: view.state, version: view.version, mode: "fresh", freshness_at: new Date().toISOString() },
    };
  };

  const resource = await assemblePaymentsResource({
    opts,
    durableEvidence,
    baseStatement,
    masJoin,
    masGovernedResources,
    issuer,
    conn,
    mode,
    as: {
      jwksUri: serverJwksUri,
      jwks: serverJwks,
      keyRoles: rsKeyRoles,
      challengeSigner,
      asIssuer: rsAsIssuer,
      txnChallenge: txnChallengePublication,
    },
    loadView,
    // @spec metering#metering, mission-template#standing-payment-exception
    // (#813, #816, decision d): each Mission's budget binding, derived on the
    // PDP side from the kernel's committed policy snapshot. The PEP's view is
    // never consulted for it.
    budgetBindings: (mission) => kernelBudgetBinding(kernel, mission),
    serveAudience: asNative,
    release: {
      closeAuthServer: async () => {
        await authServer?.closeAuthServer();
      },
      closeOwnedStores: () => {
        if (opts.rasRedemptions) authServer?.ras.close();
        if (opts.kernelStore) kernel.close();
      },
    },
  });
  // #813, D877: the AS's budget exposure port reads this domain from here on.
  budgetCounterDomain = resource.pdpClaims;
  paymentsServerRef = resource.server;
  const {
    payments,
    pdpClaims,
    writeReservations,
    evidenceRetention,
    evidenceKeySets,
    receiptIssuerScope,
    evidence,
    egressEvidence,
    connectors,
    revokedInstances,
    actorRecords,
    decisionChannel,
    pep,
    server,
    reconciler,
    masGovernedChannel,
    resourceChannel,
  } = resource;

  // Transparency + producers.
  const transparencyKey = TOPOLOGY.keys.transparency;
  const pdpEvidenceKey = TOPOLOGY.keys.pdpEvidence;
  const tKeys = await generateKeyPair(transparencyKey.alg, { extractable: true });
  const transparency = new TransparencyService({ key: tKeys.privateKey, kid: transparencyKey.kid, issuer: TOPOLOGY.issuers.transparency });
  const pdpProducerKeys = await generateKeyPair(pdpEvidenceKey.alg, { extractable: true });
  const producerPub = { ...(await exportJWK(pdpProducerKeys.publicKey)), kid: pdpEvidenceKey.kid, alg: pdpEvidenceKey.alg };
  const tPub = { ...(await exportJWK(tKeys.publicKey)), kid: transparencyKey.kid, alg: transparencyKey.alg };
  const producerKey = { iss: TOPOLOGY.issuers.pdp, key: pdpProducerKeys.privateKey, kid: pdpEvidenceKey.kid };
  const retainedEvidence = new Map<string, unknown>();
  const receipts = new Map<string, Receipt>();

  const publishEvidence = async (missionId: string, evidenceType: string, ev: Record<string, unknown>) => {
    const stmt = await signStatement(producerKey, { missionId, evidenceType, evidence: ev as never });
    receipts.set(stmt.jws, await transparency.register(stmt));
    retainedEvidence.set(stmt.digest, ev);
  };

  // @spec mission-base#management, status#mission-lifecycle-endpoint (D1460
  // C-F1): the operator console's lifecycle operations go to the protected
  // surfaces only: the record operator's DELETE with a separately authorized
  // evidence read, and the Lifecycle endpoint under the lifecycle console's
  // own credential. Without an authorization server, or without a lifecycle
  // console (the as-native target), the console offers no lifecycle operation.
  const consoleAs = authServer;
  const consoleLifecycle = consoleAs?.lifecycleConsole;
  const operations =
    consoleAs && consoleLifecycle
      ? protectedConsoleOperations({
          issuer: consoleAs.asUrl,
          recordOperator: consoleAs.recordOperator,
          lifecycleConsole: consoleLifecycle,
          evidence: () => agentRevocationEvidence(consoleAs.asUrl, consoleAs.agentClientJwk, { allowLoopbackHttp: true }),
          trustedKids: [TOPOLOGY.keys.asStatus.kid],
          // The shared demo runs on loopback: a development deployment (D1468).
          allowLoopbackHttp: true,
        })
      : undefined;
  const bff = new ConsoleBff({
    kernel,
    ...(operations ? { operations } : {}),
    ars,
    transparency,
    retrieveEvidence: (_m, digest) => retainedEvidence.get(digest),
    producerJwks: { keys: [producerPub as never] },
    serviceJwks: { keys: [tPub as never] },
    receiptFor: (s: SignedStatement) => receipts.get(s.jws),
    // @spec activity-log — the joined read-view reads the producer-retained
    // stores in place (D32): the PEP/transaction store, the egress gate store,
    // and (auth-server path only) the issuer store. No store is relocated.
    activity: {
      evidence: [evidence, egressEvidence],
      ...(issuerEvidenceStore ? { issuerEvidence: issuerEvidenceStore } : {}),
    },
  });

  const catalog = new CatalogProvider(kernel, CATALOG_SERVICES, { arsIntakeUrl: TOPOLOGY.endpoints.arsIntake, issuer });

  return {
    kernel,
    approverLogin,
    decisionChannel,
    pdpClaims,
    writeReservations,
    reconciler,
    reloadTrust: () => {
      if (!rsAsIssuer) return;
      const keys = readTopologyKeys();
      server.reloadKeyRoles({
        accessToken: trustedKids(keys.asToken),
        attenuationRoot: [],
        transactionToken: trustedKids(keys.asTxn),
      });
      rasContinuationKeys?.setRoles({
        continuation: { kids: trustedKids(keys.asContinuation), algs: [keys.asContinuation.alg] },
      });
    },
    fga,
    modelId,
    payments,
    evidence,
    evidenceRetention,
    evidenceKeySets,
    ...(receiptIssuerScope ? { receiptIssuerScope } : {}),
    egressEvidence,
    ...(issuerEvidenceStore ? { issuerEvidence: issuerEvidenceStore } : {}),
    ...(operationProfiles ? { operationProfiles } : {}),
    connectors,
    pep,
    server,
    transparency,
    catalog,
    bff,
    ars,
    issuer,
    revokedInstances,
    actorRecords,
    ...(masGovernedChannel ? { masGovernedChannel } : {}),
    ...(resourceChannel ? { resourceChannel } : {}),
    pdpMode: mode,
    viewFor,
    publishEvidence,
    onEnforce: resource.onEnforce,
    ...(authServer ? { authServer } : {}),
  };
}

/** The options {@link composeStack} takes. */
export type ComposeStackOptions = Parameters<typeof composeStack>[0];

/**
 * @spec mission#approval-authentication (#826, D425) — a demo approval that
 * goes straight to the kernel meets the same published floor as the approval
 * interaction: the derived authority is classified, and any invoked floor is
 * checked against the stack's recorded console login. Refuses by throwing.
 */
export function assertDemoApprovalFloor(stack: DemoStack, authority: readonly AuthorityEntry[]): void {
  const floor = evaluateApprovalFloor(APPROVAL_FLOOR, authority, stack.approverLogin, {
    interactive: true,
    nowSeconds: Math.floor(stack.kernel.nowDate().getTime() / 1000),
  });
  if (floor.outcome === "refused") throw new Error(`approval refused: ${floor.reason}`);
}

/** Approve a demo mission for alice, approved by bob (write-bearing governance). */
export function approveDemoMission(stack: DemoStack): { id: string } {
  const intent = validateMissionIntent(
    JSON.stringify({
      goal: "Pay approved Acme invoices for Q3",
      target_resources: [DERIVATION_POLICY.ceiling[0].resource],
      expires_at: defaultMissionExpiry(stack.kernel.nowDate()),
    }),
  );
  // The authority proposal: what the wire submits as the standard RFC 9396
  // authorization_details parameter beside mission_intent.
  const proposedAuthority: AuthorityEntry[] = [
    {
      type: "mission_resource_access",
      resource: DERIVATION_POLICY.ceiling[0].resource,
      actions: ["payments:invoice.read", "payments:payment.schedule", "payments:payment.execute", "payments:remittance.send"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];
  assertDemoApprovalFloor(stack, stack.kernel.derive(intent, proposedAuthority));
  return stack.kernel.approve({
    intent,
    proposedAuthority,
    subject: { iss: ISS, sub: "alice" },
    approver: { iss: ISS, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-demo-${stack.kernel.allMissions().length + 1}`,
  });
}

/**
 * @spec txn-authorization#offline-verification step 2 — present a transaction
 * credential the only way it can be presented: over a REAL HTTP MCP request,
 * DPoP-bound to the key the challenge committed to and naming THIS credential
 * (`ath`). The in-process channel has no request to bind a proof to, so it
 * cannot carry this class at all; the challenged retry goes over HTTP.
 */
export async function callWithTransactionCredential(
  server: McpPaymentsServer,
  credential: string,
  dpopKeys: DpopKeys,
  tool: string,
  args: Record<string, unknown>,
): Promise<MediatedToolResult> {
  const channel = await createHttpMcpChannel(server);
  try {
    const { client, close } = await createHttpMediatedClient(channel.url, credential, dpopKeys);
    try {
      return await client.callTool(tool, args);
    } finally {
      await close();
    }
  } finally {
    await channel.close();
  }
}
