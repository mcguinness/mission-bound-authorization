/** Assembly: kernel + adapters + keys. Used by server.ts and tests. */

import type { MissionStatusRateLimit } from "./adapters/status-rate-limit.js";
import {
  INTROSPECTION_PRINCIPALS,
  DESIGNABLE_CLIENTS,
  GOVERNED_RESOURCES,
  type GovernedResourcePolicy,
  MAS_JOIN,
  type IntrospectionPrincipal,
  ACTOR_PROFILES,
  AUTHORITY_SOURCES,
  CANONICAL_RESOURCE,
  CHILD_MISSION_CARRYOVER,
  CONTAINMENT_POLICY,
  DEMO_DISPATCH_POLICIES,
  demoReconciliationTemplate,
  DERIVATION_POLICY,
  seedAgentClient,
  seedChildClient,
  seedGovernedClient,
  seedLedgerReconcilerClient,
  seedTrustedSources,
  type SeededTrustedSource,
  RESOURCE_CONTRACTS,
  SCOPE_PROJECTION,
  TOPOLOGY,
  TRANSFORMATION_CAPABILITIES,
  type TransformationCapabilities,
  USERS,
  APPROVAL_FLOOR,
  ACTION_APPROVAL_POLICY,
  type ActionApprovalPolicy,
  type ApprovalFloorPolicy,
  type RequestProvenanceConfig,
} from "@mission/demo-data";
import { randomBytes } from "node:crypto";
import { DEFERRED_CODE_TTL_S as DEFERRED_AUTHORIZATION_CODE_TTL_S } from "./adapters/deferred-mission-approval.js";
import { DEFERRAL_EXPIRES_IN } from "./kernel/deferral-lifetime.js";
import { INTERACTION_TTL_S, PROVIDER_CLOCK_TOLERANCE_S } from "./kernel/interaction-lifetime.js";
import { REQUEST_PROVENANCE_EVIDENCE_TYPE } from "./kernel/request-provenance.js";
import { createRequestProvenanceEvidenceType } from "./kernel/request-provenance-evidence.js";
import { type RequestProvenanceStore, SqliteRequestProvenanceStore } from "./kernel/request-provenance-store.js";
import type { IntentSubmissionEvidenceType } from "./kernel/intent.js";
import type { DeploymentDefinedTypes } from "./kernel/authorization-details-metadata.js";
import type { ResourceContractDeclarations, ScopeProjectionMapping } from "@mission/core";
import {
  type AuthorityDependencyDeclaration,
  type AuthorityDependencyEnforcement,
  type AuthorityDependencyEvidence,
  type AuthorityDependencyResolver,
  evaluateAuthorityDependency,
} from "@mission/core";
import { exportJWK, generateKeyPair, importJWK, type CryptoKey, type JWK } from "jose";
import { signHistoricalKeySet } from "./kernel/historical-key-set.js";
import {
  generateEphemeralSigningKeys,
  loadSigningKeyRingState,
  SigningKeyRingError,
  type SigningKeySource,
} from "./kernel/signing-key-ring.js";
import type Provider from "oidc-provider";
import type { ApprovalSessionStore } from "./adapters/approval-resolution.js";
import { cancelDeviceSession, type DeviceCancellation } from "./adapters/device-authorization.js";
import { AuthorityReconciler } from "./adapters/authority-reconciler.js";
import { capabilityEnabled, INTENT_DIRECT_SUBMISSION_CAPABILITIES, type ProviderCapability, servedCapabilities } from "./adapters/capabilities.js";
import { acceptsBaseOnly, implementsLayers, layersOf, type MissionLayers } from "./adapters/mission-layers.js";
import type { BudgetExposurePort } from "./kernel/budget-exposure.js";
export { APPROVAL_SUBJECT_HEADER, ApprovalSessionStore, MISSION_APPROVAL_SCOPE, type ApprovalPrincipal } from "./adapters/approval-resolution.js";
export { DEVICE_SESSION_ENDED, type DeviceCancellation } from "./adapters/device-authorization.js";
export { RENDER_REVISION_HEADER } from "./adapters/approval-render-revision.js";
export { AuthorityReconciler, type ReconcileOutcome } from "./adapters/authority-reconciler.js";
export {
  governedResourceRefusal,
  isMissionGovernedResource,
  withoutGovernedResource,
} from "./adapters/governed-resources.js";
export {
  type ActingToken,
  type ActingTokenResult,
  JOIN_ASSERTION_ENDPOINT_PATH,
  type JoinAssertionDeployment,
  type JoinAssertionEvent,
  JoinAssertionService,
  type JoinEnrollment,
  type JoinEnrollmentConfig,
  type JoinEnrollmentRole,
  type JoinEvaluation,
  type TokenConfirmation,
} from "./adapters/join-assertion.js";
import { ApproverLoginRelyingParty, type ApproverLoginOptions } from "./adapters/approver-login.js";
export {
  APPROVER_LOGIN_CALLBACK_PATH,
  APPROVER_LOGIN_COOKIE,
  ApproverLoginError,
  loginCookieName,
  ApproverLoginRelyingParty,
  type ApproverIdentityMapping,
  type ApproverLoginOptions,
  type ValidatedLogin,
} from "./adapters/approver-login.js";
import { type DpopProofReplay, newDpopProofReplay } from "./adapters/dpop-replay.js";
import {
  assertJoinEnrollment,
  enrolleeOf,
  type JoinAssertionDeployment,
  JoinAssertionService,
  type JoinEnrollmentConfig,
} from "./adapters/join-assertion.js";
import { authenticateLifecycleClient } from "./adapters/lifecycle-endpoint.js";
import {
  buildProvider,
  type LifecycleClientGrants,
  type LifecycleMissionScope,
  type ProtectedEventSource,
  type ServiceTokenPrincipal,
  type TxnArs,
} from "./adapters/provider.js";
import { renewalNoneReachable, renewalResolver } from "./adapters/renewal-form.js";
import { VerifyOnlySigningKey } from "./adapters/verify-only-signing-key.js";
import type { CrossOrgOptions } from "./adapters/cross-org-grant.js";
import { bindAuthoritySourceCatalog } from "./kernel/authority-source.js";
import { mappedAudiences } from "./kernel/approved-audience.js";
import { IssuerEvidenceStore } from "./kernel/issuer-evidence.js";
import { defaultSubjectResolver, type SubjectResolver } from "./adapters/continuation-grant.js";
import type { CarryoverConfig } from "./kernel/carryover.js";
import { revokeChildrenCreatedByAnotherClient } from "./kernel/child-delegation.js";
import {
  DEFAULT_EXPANSION_RATE_LIMIT,
  type DrawdownRemediation,
  ExpansionRateLimiter,
  revokeDrawdownSuccessorsRequestedByAnotherClient,
  revokeSuccessorsExpandedByAnotherClient,
  type SuccessorRemediation,
} from "./kernel/expansion.js";
import type { ContinuationIssuer } from "./kernel/continuation-assertion.js";
import type { DestinationClientRegistration } from "./kernel/cross-domain.js";
import { ContinuationStore, DEFAULT_CONTINUATION_HOP_LIMIT } from "./kernel/continuation-store.js";
import { TokenIssuanceStore } from "./kernel/token-issuance-store.js";
import { DeferralStore, ExpansionDeferralStore } from "./kernel/deferred.js";
import type { GovernedPolicyApprovalConfig } from "./kernel/governed-policy-approval.js";
import { directApprovalRuleFrom } from "./kernel/direct-approval-record.js";
import { type DrawdownRecordingRule, drawdownRecordingRuleFrom } from "./kernel/drawdown-approval-record.js";
import { type ModelAdvisor, MissionApprovalDeferralStore } from "./kernel/mission-approval-deferral.js";
import {
  CreationIdempotencyStore,
  DEFAULT_CREATION_TOMBSTONE_TTL_S,
} from "./kernel/creation-idempotency.js";
import {
  DEFAULT_DISCHARGE_EVENT_TTL_S,
  DEFAULT_LIFECYCLE_NONCE_TTL_S as LIFECYCLE_NONCE_TTL_S,
} from "./kernel/lifecycle-idempotency.js";
import type { DerivationPolicy, EffectiveAuthoritySource } from "./kernel/derive.js";
import type { DelegationAuthorizationPolicy } from "./kernel/eligibility-provenance.js";
import type { ChildCreationAuthorizationPolicy } from "./kernel/child-actor-eligibility.js";
import type { DischargeAuthorityPolicy } from "./kernel/discharge.js";
import { newReplayCache } from "./kernel/instance-assertion.js";
import { DEFAULT_SWEEP_INTERVAL_MS, MissionKernel, type SweepTimers } from "./kernel/kernel.js";
import { type ScheduleTimers, SuspensionScheduler } from "./kernel/suspension-scheduler.js";
import type { TxnAuthorizationOptions } from "./adapters/transaction-authorization.js";
import { StatusListPublisher } from "./kernel/status-list.js";
import type { ActivationPolicyRegistry } from "./kernel/activation-policy.js";
import { type ProgressiveDrawdownOptions, validateProgressiveDrawdownOptions } from "./kernel/progressive.js";
import { createTemplate, type DispatchPolicies } from "./kernel/template.js";
import { trustedCapabilityResolver } from "./adapters/capability-resolver.js";
import { TemplateStore } from "./kernel/template-store.js";
import { TERMINAL_STATES } from "./kernel/types.js";
import type { LifecycleCommit, MissionRecord } from "./kernel/types.js";

export {
  MissionKernel,
  GateError,
  LifecycleConflictError,
  MissionNotFoundError,
  MissionStateUnavailableError,
  ObservationWatermarkError,
  StaleVersionError,
  KernelIssuerMismatchError,
  STATUS_SIGNING_ALG,
  DEFAULT_SWEEP_INTERVAL_MS,
  SYSTEM_SWEEP_TIMERS,
  type SweepTimers,
  type DischargeReceiptObservation,
  type ObservationWatermark,
  type ScheduleFire,
  type StatusObservation,
  type StatusObservationOptions,
} from "./kernel/kernel.js";
export {
  MAX_TIMER_DELAY_MS,
  SCHEDULE_RETRY_DELAY_MS,
  type ScheduleDelivery,
  type ScheduleTimers,
  SuspensionScheduler,
  SYSTEM_SCHEDULE_TIMERS,
} from "./kernel/suspension-scheduler.js";
export {
  DerivationReservationStore,
  type DerivationReservation,
  type DerivationReservationResult,
  type DerivationReservationState,
} from "./kernel/derivation-reservations.js";

export { MISSION_ID_ENTROPY_BYTES, newMissionId } from "./kernel/mission-id.js";
export {
  activateSigningKeyGeneration,
  AS_SIGNING_ROLES,
  type AsSigningKeys,
  type AsSigningRole,
  compromiseSigningKeyGeneration,
  generationKid,
  initSigningKeyRing,
  JWKS_MAX_AGE_SECONDS,
  bindSigningKeyRing,
  type KeyBindingOptions,
  type KernelStoreConfig,
  kernelStoreFromEnv,
  loadSigningKeyRing,
  loadSigningKeyRingState,
  migrateSigningKeyRing,
  retireSigningKeyGeneration,
  type SigningKeyRetention,
  type SigningKeyRingVerification,
  type RoleSigningKeys,
  SIGNING_KEY_RING_FORMAT,
  SIGNING_KEY_RING_FORMAT_V1,
  SIGNING_KEY_STATES,
  SigningKeyRingError,
  type SigningKeySource,
  type SigningKeyState,
  signingKeysFromEnv,
  stageSigningKeyGeneration,
  verifySigningKeyRing,
  type WithdrawnSigningKey,
} from "./kernel/signing-key-ring.js";
export {
  checkKeyBindings,
  initKeyBindings,
  KEY_BINDINGS_FORMAT,
  type KeyBinding,
  KeyBindingError,
  type KeyBindingRecord,
  type KeyBindingReplacement,
  recordedKids,
} from "./kernel/key-bindings.js";
export {
  HISTORICAL_JWKS_PATH,
  HISTORICAL_KEY_SET_MEDIA_TYPE,
  HISTORICAL_KEY_SET_TYP,
  historicalKeys,
  signHistoricalKeySet,
} from "./kernel/historical-key-set.js";
export {
  attachCapabilitySources,
  type CapabilitySourceResolution,
  type CapabilitySourceResolver,
  inheritCapabilitySources,
} from "./kernel/capability-binding.js";
export {
  buildContainmentEvidence,
  containmentEvidenceBytes,
  CONTAINMENT_EVIDENCE_MEDIA_TYPE,
  type ContainmentEvidence,
  type ContainmentPolicy,
  type ContainmentSelector,
  ContainmentSelectorError,
  UnknownProtectedEventError,
} from "./kernel/containment.js";
export {
  IssuerEvidenceStore,
  type IngestionEvidenceInput,
} from "./kernel/issuer-evidence.js";
export {
  type DeliveryDisposition,
  type DurableCommitSubscriber,
  LEGACY_LIFECYCLE_EVENT_PAYLOAD_VERSION,
  LIFECYCLE_EVENT_PAYLOAD_VERSION,
  LifecycleOutbox,
  readPersistedCommit,
} from "./kernel/lifecycle-outbox.js";
export {
  LEGACY_TERMINAL_REASONS,
  normalizeLegacyCommit,
  normalizeStoredLifecycle,
  observeExpiry,
  parentTerminatedTermination,
  parseTermination,
  UNKNOWN_TERMINATION_REASON,
} from "./kernel/termination.js";
export {
  composeTombstoneRetentionSeconds,
  DEFAULT_AUDIT_RETENTION_S,
  DEFAULT_CLOCK_SKEW_S,
  type MissionTombstone,
  MissionIdReuseError,
  MissionTombstoneStore,
  type TombstoneRetentionInputs,
} from "./kernel/tombstones.js";
export {
  readRecoveryWitness,
  reconcileKernelRecovery,
  RecoveryReconciliationError,
  RecoveryUncertainError,
  type RecoveryReconciliation,
  type RecoveryUncertainReason,
  type RecoveryWitnessRecord,
  witnessSharesStoreTree,
} from "./kernel/recovery-witness.js";
export type { ProtectedEventSource } from "./adapters/provider.js";
export {
  ALL_PROVIDER_CAPABILITIES,
  capabilityEnabled,
  capabilityServed,
  type ProviderCapability,
  servedCapabilities,
  TOKEN_EXCHANGE_CAPABILITIES,
} from "./adapters/capabilities.js";
export type { MissionLayers } from "./adapters/mission-layers.js";
export {
  DEFAULT_SERVICE_TOKEN_PRINCIPALS,
  type LifecycleClientGrants,
  type LifecycleClientPolicy,
  type LifecycleMissionScope,
  MISSION_DISCHARGE_SCOPE,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_RESUME_SCOPE,
  MISSION_STATUS_RESPONSE_MEDIA_TYPE,
  MISSION_STATUS_SCOPE,
  type ServiceTokenPrincipal,
} from "./adapters/provider.js";
export {
  creationAcceptanceRef,
  DEFAULT_MAX_EVIDENCE_ENTRIES,
  DEFAULT_MAX_EVIDENCE_ENTRY_BYTES,
  DEFAULT_MAX_EVIDENCE_VERIFICATION_WORK,
  INTENT_SUBMISSION_EVIDENCE_TYPES,
  IntentError,
  type IntentSubmissionAcceptedReference,
  type IntentSubmissionEvidenceResumed,
  type IntentSubmissionEvidenceResumeInput,
  type IntentSubmissionEvidenceType,
  type IntentSubmissionEvidenceTypes,
  type IntentSubmissionEvidenceVerifyInput,
  type IntentSubmissionEvidenceWork,
  type IntentSubmissionPresenter,
  provisionalIntentHash,
  registerIntentSubmissionEvidenceType,
  resumeRecordedIntentSubmissionEvidence,
  SubmissionAdmission,
  type SubmissionAdmissionHold,
  type SubmissionEvidenceBounds,
  type SubmissionIntakeOptions,
  unregisterIntentSubmissionEvidenceType,
  validateAuthorityProposal,
  validateIntentSubmissionEvidence,
  validateMissionIntent,
  validateMissionIntentSubmission,
  verifyIntentSubmissionEvidence,
} from "./kernel/intent.js";
export {
  createRequestProvenanceEvidenceType,
  type RequestProvenanceEvidenceTypeOptions,
} from "./kernel/request-provenance-evidence.js";
export {
  InMemoryRequestProvenanceStore,
  type RequestProvenanceAcceptance,
  type RequestProvenanceRecord,
  type RequestProvenanceStore,
  SqliteRequestProvenanceStore,
} from "./kernel/request-provenance-store.js";
export {
  deriveAuthoritySet,
  deriveAuthoritySetWithProvenance,
  type DerivationPolicy,
  type DerivedAuthority,
  type EffectiveAuthoritySource,
  isSubsetEntry,
  isSubsetSet,
  type OriginProjection,
  projectThroughEffective,
  projectThroughEffectiveWithOrigin,
  SourceUnavailableError,
} from "./kernel/derive.js";
export {
  assertDischargeAuthoritiesResolvable,
  conditionDigest,
  conditionsNoBroader,
  DISCHARGE_EVENT_ID_RE,
  DISCHARGE_RECEIPT_MEDIA_TYPE,
  DISCHARGE_RECEIPT_TYP,
  DISCHARGE_AUTHORITY_RE,
  type DischargeAssertion,
  type DischargeAuthorityMapping,
  type DischargeAuthorityPolicy,
  dischargeAssertionFingerprint,
  DischargeConflictError,
  DischargeNotFoundError,
  DischargeTraversalError,
  type DischargeOutcome,
  type DischargeRefusalReason,
  type DischargeRequest,
  type DischargeResult,
  type DischargeTargetForm,
  entryDigest,
  EVIDENCE_REF_MAX_CHARS,
  mappingPermits,
  resolveConditionMapping,
  targetFormOf,
  terminalWhenOf,
  unionConditions,
} from "./kernel/discharge.js";
export {
  CONDITION_SELECTOR_PREFIX,
  CONDITION_SELECTOR_RE,
  type DischargeTargetTriple,
  DischargeSelectorStore,
} from "./kernel/discharge-selector-store.js";
export {
  DEFAULT_DISCHARGE_EVENT_TTL_S,
  DEFAULT_LIFECYCLE_NONCE_TTL_S,
  type DischargeEventAudit,
  type DischargeEventKey,
  DischargeEventStore,
  LIFECYCLE_ENDPOINT_KEY,
  type LifecycleNonceKey,
  type LifecycleResponseMaterial,
  type LifecycleDisclosure,
  type LifecycleResponseState,
  LifecycleResponseStore,
  NO_LIFECYCLE_DISCLOSURE,
  type RetainedLifecycleResponse,
  type StoredDischargeEvent,
  type StoredLifecycleResponse,
} from "./kernel/lifecycle-idempotency.js";
export {
  contractOperationProfiles,
  missionResourceAccessProfile,
  type OperationProfile,
  OperationProfileRegistry,
  type OperationResolution,
  type ResolvedOperation,
} from "./kernel/operation-profile.js";
export { delegatePermitted, type DelegateCandidate } from "./kernel/delegate-matcher.js";
export {
  ceilingOrigin,
  combineOrigins,
  DENY_ALL_DELEGATION_POLICY,
  type DelegationAuthorizationPolicy,
  type DelegationCandidate,
  type DelegationPolicyRequest,
  delegateEligibility,
  type EligibilityOrigin,
  type EligibilityOutcome,
  gateDelegableAuthority,
  inheritOrigins,
  type PolicyCheck,
  type RetainedOrigin,
} from "./kernel/eligibility-provenance.js";
export {
  type ChildActorParent,
  type ChildActorRefusal,
  childActorCeilingOrigin,
  childActorRefusal,
  type ChildCreationAuthorizationPolicy,
  type ChildCreationPolicyRequest,
  DENY_ALL_CHILD_CREATION_POLICY,
  inheritChildActorOrigins,
  presentedChildActorPermitted,
} from "./kernel/child-actor-eligibility.js";
export {
  ACTION_IDENTIFIER,
  ACTION_VALUE,
  authorizationDetailsTypesMetadata,
  AUTHORIZATION_DETAILS_TYPES_METADATA,
  MISSION_RESOURCE_ACCESS_SCHEMA,
  MISSION_RESOURCE_ACCESS_TYPE,
  SUPPORTED_AUTHORIZATION_DETAILS_TYPES,
  validateMissionResourceAccessSchema,
  type AuthorizationDetailsTypeMetadata,
  type DeploymentDefinedType,
  type DeploymentDefinedTypes,
} from "./kernel/authorization-details-metadata.js";
export * from "./kernel/types.js";
export {
  issueCrossDomainGrant,
  audienceScopedAuthority,
  RequestedAuthorityExceededError,
  AuthorityNarrowedToEmptyError,
  DestinationClientUnresolvedError,
  resolveDestinationClientId,
  type DestinationClientRegistration,
  ID_JAG_TYP,
  ID_JAG_TOKEN_TYPE,
} from "./kernel/cross-domain.js";
export {
  deriveAttenuationRoot,
  mintChildOffline,
  deriveCrossOrgRoot,
  deriveCrossOrgChild,
  mintCrossOrgChild,
  mapAuthorityToCeiling,
  AAT_TYP,
  MAX_ROOT_LIFETIME_S,
  type AatToolMap,
  type AttenuatedAuthority,
  type DeriveRootInput,
  type MintChildOptions,
  type MintedRoot,
  type RequestedAuthority,
  type CrossOrgRootInput,
  type CrossOrgChildOptions,
  type CrossOrgHopActor,
} from "./kernel/attenuation.js";
export {
  verifyCrossOrgChain,
  ChainVerificationError,
  WORKLOAD_ATTESTATION_TYPE,
  type FederationConfig,
  type VerifiedChain,
  type VerifiedHop,
} from "./kernel/cross-org-chain.js";
export {
  handleCrossOrgChainExchange,
  type CrossOrgOptions,
  type CrossOrgDerivationRecord,
  type PrincipalMappingEntry,
} from "./adapters/cross-org-grant.js";
export {
  CatalogProvider,
  type ServiceSeed,
  type CatalogService,
  type CatalogFilter,
  type ConnectionStatus,
} from "./kernel/catalog.js";
export {
  validateInstanceAssertion,
  newReplayCache,
  InstanceAssertionError,
  CLIENT_INSTANCE_JWT_TYP,
  CLIENT_INSTANCE_TOKEN_TYPE,
  type InstanceIssuer,
  type ValidatedInstance,
} from "./kernel/instance-assertion.js";
export {
  validateContinuationAssertion,
  checkContinuationFreshness,
  ContinuationAssertionError,
  IDENTITY_CONTINUATION_JWT_TYP,
  IDENTITY_CONTINUATION_TOKEN_TYPE,
  MAX_CONTINUATION_LIFETIME_S,
  CONTINUATION_CLOCK_SKEW_S,
  type ContinuationIssuer,
  type ContinuationActor,
  type ValidatedContinuation,
} from "./kernel/continuation-assertion.js";
export {
  ContinuationStore,
  DEFAULT_CONTINUATION_HOP_LIMIT,
  type AnchorType,
  type ContinuationState,
  type AuthEnvelope,
  type HandleLookup,
  type ResolvedAnchor,
  type ResolvedContinuation,
} from "./kernel/continuation-store.js";
export {
  constructDelegatedIssuance,
  delegatedContextActor,
  type DelegatedIssuance,
  type DelegationGate,
} from "./kernel/delegation.js";
export {
  createExpansion,
  DEFAULT_EXPANSION_RATE_LIMIT,
  ExpansionRateLimiter,
  revokeDrawdownSuccessorsRequestedByAnotherClient,
  revokeSuccessorsExpandedByAnotherClient,
  successorMissionClaim,
  successorWidensOnly,
  type ContainmentHistoryEntry,
  type DrawdownRemediation,
  type ExpansionEvidence,
  type ExpansionInput,
  type ExpansionResult,
  type SuccessorRemediation,
  type UnresolvedDrawdownProvenance,
  type UnresolvedSuccessorProvenance,
} from "./kernel/expansion.js";
export {
  createChildMission,
  childMissionClaim,
  childEvidenceBytes,
  revokeChildrenCreatedByAnotherClient,
  ChildDelegationError,
  CHILD_EVIDENCE_MEDIA_TYPE,
  MAX_CHILD_DEPTH,
  type ChildActor,
  type ChildDenialReason,
  type CreateChildInput,
  type ChildResult,
} from "./kernel/child-delegation.js";
export {
  applyCarryoverInCallerTx,
  CARRYOVER_APPROVAL_EVENT_TYP,
  CARRYOVER_CHANGE_CLASSES,
  CARRYOVER_EVIDENCE_JWS_TYP,
  CARRYOVER_EVIDENCE_MEDIA_TYPE,
  CARRYOVER_EVIDENCE_TYP,
  CARRYOVER_MANIFEST_TYP,
  carryoverApprovalEventId,
  carryoverEvidenceHash,
  CarryoverError,
  carryoverManifestHash,
  CarryoverRetrievalError,
  CarryoverStore,
  commitCarryoverManifest,
  decodeCarryoverEvidence,
  prepareCarryover,
  readCarryoverMap,
  verifyCarryoverEvidence,
  type ApplyCarryoverInput,
  type ApplyCarryoverResult,
  type CarryoverChangeClass,
  type CarryoverCommittedResult,
  type CarryoverConfig,
  type CarryoverEntry,
  type CarryoverEntryPair,
  carryoverEntryPairs,
  type CarryoverEvidence,
  type CarryoverExclusionPolicy,
  type CarryoverExternalState,
  type CarryoverExternalStateAdapter,
  type CarryoverManifest,
  type CarryoverMap,
  type CarryoverMapRow,
  type CarryoverPlan,
  type CarryoverRef,
  type CarryoverRefusalCode,
  type CarryoverReplacementProposal,
  type CarryoverReplacementRow,
} from "./kernel/carryover.js";
export {
  produceWorkProduct,
  ingestWorkProduct,
  bindWorkProduct,
  type BindWorkProductInput,
  ProvenanceCustodyError,
  type ProvenanceMediator,
  type ProvenanceCustodyDenialReason,
  type WorkProduct,
  type ProduceWorkProductInput,
  type IngestWorkProductInput,
  type IngestedWorkProduct,
} from "./kernel/work-products.js";
export {
  verifyWorkProductBinding,
  signWorkProductBinding,
  computeArtifactDigest,
  computeProvenanceDigest,
  workProductBytes,
  WORK_PRODUCT_BINDING_TYP,
  WORK_PRODUCT_PROVENANCE_TYP,
  type WorkProductBindingPayload,
  type SignWorkProductBindingOptions,
  type VerifyWorkProductBindingOptions,
  type BindingVerifyResult,
} from "@mission/mcp-payments";
export {
  mintChildGrant,
  CHILD_GRANT_TYP,
  CHILD_JWT_BEARER_GRANT_TYPE,
  MAX_CHILD_GRANT_LIFETIME_S,
  type MintChildGrantInput,
} from "./adapters/child-grant.js";
export {
  activationPolicyMatches,
  type ActivationPolicyRegistry,
  mintActivationPolicyRef,
  type RegisteredActivationPolicy,
  verifiedActivationPolicy,
} from "./kernel/activation-policy.js";
// @spec approval-governance#activation-policy-commitment: the retained activation policy
// snapshots (MissionKernel.activationPolicySnapshots) and the audit check
// MissionKernel.verifyActivationPolicyCommitment returns.
export {
  type ActivationPolicyCommitmentCheck,
  ActivationPolicyRetentionError,
  type ActivationPolicySnapshotKey,
  ActivationPolicySnapshotStore,
  committedActivationPolicy,
  type EvaluatedActivationPolicy,
  type RetainedActivationPolicySnapshot,
} from "./kernel/activation-policy-snapshots.js";
// @spec authority-server#join-assertion-artifact (#1560): the retained join
// evidence events (MissionKernel.joinEvidence).
export {
  JoinEvidenceRetentionError,
  JoinEvidenceStore,
  type RetainedJoinAssertionEvent,
} from "./kernel/join-evidence-store.js";
export {
  AGR_ENVELOPE_FORMAT,
  AGR_JWS_CTY,
  AGR_JWS_TYP,
  type AgrAssertion,
  type ApprovalGovernanceRecord,
  ApprovalGovernanceError,
  ApprovalGovernanceRecordStore,
  approvalGovernanceRecordDigest,
  assertAccountableApprover,
  assertAssertionAuthority,
  assertContributing,
  assertGovernedPolicyRecord,
  checkPortableApprovalBinding,
  type HumanAuthority,
  jwsMediaTypeMatches,
  type PolicyAuthority,
  type PortableApprovalBindingResult,
  type PortableMissionReference,
  type ServiceAuthority,
  assertMissionBinding,
  signApprovalGovernanceRecord,
  type UnsignedApprovalGovernanceRecord,
  verifyApprovalGovernanceRecord,
} from "./kernel/approval-governance.js";
export {
  activateGovernedPolicy,
  classifyHighRisk,
  eligibleGovernedPolicyConsents,
  evaluateGovernedPolicyRules,
  type GovernedActivation,
  type GovernedActivationInput,
  type GovernedPolicyApprovalConfig,
  GovernedPolicyConfigError,
  type GovernedPolicyConsent,
  type GovernedPolicyConsentDisclosure,
  governedPolicyConsentDisclosure,
  GovernedPolicyConsentStore,
  type GovernedPolicyDecision,
  GovernedPolicyError,
  type GovernedPolicyInputs,
  type GovernedPolicyRefusal,
  type GovernedPolicyRoot,
  type GovernedPolicyRules,
  HIGH_RISK_CLASSES,
  type HighRiskClass,
  parseGovernedPolicyRoot,
  parseGovernedPolicyRules,
  previewGovernedActivation,
  type ApprovalGovernanceRecheck,
  recheckApprovalGovernanceRecord,
  recheckGovernedActivation,
  type RecordedModelOutput,
  recordGovernedPolicyConsent,
  STANDARD_CLASS,
  standingConsentsAttestedUnder,
  unclassifiedActions,
  validateGovernedPolicyApprovalConfig,
  withdrawGovernedPolicyConsent,
} from "./kernel/governed-policy-approval.js";
export {
  assertDirectApprovalRecord,
  DIRECT_APPROVAL_RULE_ID,
  type DirectApprovalAuthentication,
  type DirectApprovalInputs,
  DirectApprovalRecordStore,
  type DirectApprovalRule,
  DirectApprovalRuleError,
  directApprovalRuleFrom,
  directApprovalRuleRef,
  evaluateDirectApprovalRule,
  parseDirectApprovalRule,
  type RegisteredDirectApprovalRule,
} from "./kernel/direct-approval-record.js";
export {
  type AnchoredRecord,
  type AnchorMember,
  AnchorMismatchError,
  approvalEventPreimage,
  type ResolvedAnchors,
  resolvedAnchors,
} from "./kernel/anchors.js";
export {
  assertDirectAdjudicationHuman,
  assertDirectBasisConsistent,
  DirectAdjudicationError,
  type DirectBasisMember,
  type DirectBasisMembers,
  DirectBasisMismatchError,
  type DirectBasisRecord,
  directBasisMembers,
  impliedDirectBasisMembers,
  isRecognizedApprovalBasisType,
} from "./kernel/approval-basis.js";
export {
  RECOGNIZED_RECORD_MEMBERS,
  recordExtensionsJson,
  storedExtensionMembers,
} from "./kernel/record-extensions.js";
export {
  assertDrawdownRecord,
  consentProvenanceOf,
  DRAWDOWN_RECORDING_RULE_ID,
  DrawdownApprovalRecordStore,
  type DrawdownConsentProvenance,
  drawdownGovernanceGate,
  type DrawdownRecordingRule,
  DrawdownRecordingRuleError,
  drawdownRecordingRuleFrom,
  drawdownRecordingRuleRef,
  type DrawdownRecordInputs,
  parseDrawdownRecordingRule,
  type RegisteredDrawdownRecordingRule,
} from "./kernel/drawdown-approval-record.js";
export {
  DEFAULT_MAX_PENDING_PER_CLIENT,
  DELIVERY_CLAIM_STALE_S,
  type DeliveryConfirmation,
  type MissionApprovalDeferralOptions,
  MissionApprovalDeferralError,
  MissionApprovalDeferralStore,
  type MissionApprovalPoll,
  type MissionApprovalState,
  type ModelAdvisor,
  type ModelAdvisorRequest,
  type PolicyCompletionResult,
} from "./kernel/mission-approval-deferral.js";
export {
  DEFERRAL_CODE_TOKEN_TYPE,
  DEFERRED_CODE_TTL_S,
  MISSION_APPROVAL_DEFERRAL_PREFIX,
  QUEUE_FULL_RETRY_AFTER_S,
} from "./adapters/deferred-mission-approval.js";
export {
  createTemplate,
  dispatchFromTemplate,
  findDispatch,
  recordDispatchDelivery,
  selectDispatchAgent,
  templateSubject,
  TemplateStore,
  TemplateError,
  DispatchError,
  DispatchMismatchError,
  type DispatchPolicies,
  type DispatchPolicy,
  type MissionTemplate,
  type TemplateCreate,
  type TemplateState,
  type DispatchReason,
  type CreateTemplateInput,
  type DispatchInput,
  type DispatchResult,
  type StandingPaymentConsentOptions,
  type StandingPaymentDispatchOptions,
} from "./kernel/template.js";
export { prohibitedPredicateMappingOf } from "./adapters/provider.js";
export {
  type BudgetCounterKey,
  type BudgetCounterTotals,
  type BudgetExposurePort,
  BudgetExposureUnavailableError,
  type CounterExposure,
} from "./kernel/budget-exposure.js";
export {
  ALL_PROHIBITED_PREDICATES,
  assertDispatchProhibitedCoverage,
  assertNotStandingPaymentLineage,
  assertStandingPaymentCoverage,
  assertStandingPaymentExactProfile,
  CLASS_PREDICATES,
  CONSUMPTION_BOUND_CLASS,
  DispatchProhibitedCoverageError,
  deploymentCrossDomain,
  dispatchProhibitedCoverageGaps,
  type ProhibitedPredicate,
  type ProhibitedPredicateMapping,
  prohibitedPredicatesOf,
  publishedProhibitedPredicateMapping,
  STANDING_PAYMENT_MEMBER,
  STANDING_PAYMENT_OPERATION,
  type StandingPaymentAdmission,
  StandingPaymentConfigError,
  StandingPaymentLineageError,
  StandingPaymentStore,
  type StandingPaymentBudgetBinding,
  type StandingPaymentBudgetBindingResult,
  type StandingPaymentTerms,
  standingPaymentBudgetBindingOf,
  standingPaymentExactProfileGap,
  standingPaymentRootOf,
  standingPaymentTermsOf,
  type TemplateConsentProvenance,
} from "./kernel/standing-payment.js";
export {
  recheckTemplateApprovalRecord,
  TEMPLATE_RECORDING_RULE_ID,
  TemplateApprovalRecordStore,
  templateGovernanceGate,
  type TemplateRecordInputs,
} from "./kernel/template-approval-record.js";
export {
  AUTHORITY_SOURCE_TYPES,
  assertLocalPrincipal,
  bindAuthoritySourceCatalog,
  catalogAuthoritySourceResolver,
  type AuthoritySourceBinding,
  type AuthoritySourceCatalog,
  type AuthoritySourceCatalogEntry,
  type AuthoritySourceRequest,
  type AuthoritySourceResolution,
  type AuthoritySourceResolver,
  type BoundAuthoritySourceCatalog,
  type LocalPrincipal,
  authoritySourceOf,
  isAuthoritySourceType,
  isRecognizedAuthoritySource,
  parseAuthoritySource,
  parseRecordedAuthoritySource,
  validateAuthoritySourceCatalog,
} from "./kernel/authority-source.js";
export type {
  AuthoritySourceReconciliation,
  HistoricalAuthoritySourceCatalog,
} from "./kernel/source-binding-reconciliation.js";
export type {
  AuthoritySource,
  AuthoritySourceType,
  RecordedAuthoritySource,
  UnrecognizedAuthoritySource,
} from "./kernel/types.js";
export {
  DeferralStore,
  DeferralError,
  DEFERRED_GRANT_TYPE,
  ExpansionDeferralStore,
  ExpansionDeferralError,
  ApprovalFloorRefusedError,
  type ApplyCarryoverOutcome,
  type ExpansionApproval,
  type ExpansionDeferredResult,
  type DeferralPending,
  type DeferralSlowDown,
  type DeferredToken,
} from "./kernel/deferred.js";
export { evaluateApprovalFloor, type ApprovalFloorOutcome, type AchievedApproverContext } from "./kernel/approval-floor.js";
export {
  ChallengeError,
  type ChallengeErrorCode,
  type ChallengeIssuerKeys,
  type ChallengeIssuers,
  validateChallenge,
  TXN_CHALLENGE_TYP,
  type TxnChallengeClaims,
} from "./kernel/txn-challenge.js";
export {
  MISSION_TXN_TOKEN_TYP,
  mintTransactionToken,
  type MintTransactionTokenInput,
} from "./kernel/transaction-token.js";
export {
  TxnWorkflowStore,
  type TxnWorkflowRecord,
  type TxnWorkflowState,
} from "./kernel/txn-workflow-store.js";
export type {
  DestinationPolicy,
  FreshDecision,
  FreshDecisionInput,
  TxnAuthorizationOptions,
} from "./adapters/transaction-authorization.js";
export {
  StatusListPublisher,
  signStatusListToken,
  verifyStatusListToken,
  readStatus,
  readStatusBit,
  stateToBit,
  statusListUri,
  STATUS_LIST_ID,
  STATUS_LIST_TYP,
  STATUS_LIST_MEDIA_TYPE,
  STATUS_LIST_BITS,
  STATUS_LIST_SIZE,
  STATUS_LIST_TTL_SECONDS,
  STATUS_VALID,
  STATUS_INVALID,
  STATUS_SUSPENDED,
  STATUS_UNAVAILABLE,
  type StatusListPayload,
  type StatusListClaim,
  type StatusEntry,
  type SignStatusListOptions,
  type VerifyStatusListOptions,
} from "./kernel/status-list.js";

/**
 * @spec mission#introspection (issue #541 P1-4) — strip EVERY RFC 7517/7518
 * private-key member so a JWK is safe to publish on jwks_uri: an EC key's
 * sole private member is `d`, but an RSA key ALSO carries `p, q, dp, dq, qi`
 * (the CRT primes/exponents) — stripping only `d` from an RSA private JWK
 * (the naive EC-shaped strip) still publishes the private primes. `asToken`
 * is RS256 (config/topology.json), so this matters for the injected
 * test-signing-key path below.
 */
function publicJwkOf(jwk: JWK): Record<string, unknown> {
  const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, ...pub } = jwk as JWK & {
    p?: string;
    q?: string;
    dp?: string;
    dq?: string;
    qi?: string;
  };
  return pub;
}

/**
 * @spec status#lifecycle-authorization, status#mission-status-authentication:
 * a dedicated client of the Mission Lifecycle endpoint, authenticated by
 * private-key JWT; a client holding `mission_status` may also read another
 * client's Mission Status at the Mission Record endpoint (W2, D1441 A)
 * ({@link buildAuthorizationServer}'s `lifecycleClients`).
 */
export interface LifecycleClientRegistration {
  client_id: string;
  client_name: string;
  /** The public half of the client's ES256 signing key; the private half stays at the client. */
  jwks: { keys: Record<string, unknown>[] };
  /** The lifecycle grants bound to this client, `mission_lifecycle` for the state operations. */
  grants: readonly string[];
  /** @spec status#lifecycle-authorization (#1535): the operations `mission_lifecycle` reaches for this client; absent, all. */
  operations?: readonly string[];
  /** @spec status#lifecycle-authorization (#1535): the Missions it reaches; absent, every Mission. */
  missions?: LifecycleMissionScope;
  /**
   * @spec status#mission-status-response (#1682, D795): the disclosure
   * privileges bound to this client; `provenance` admits `authority_hash` on
   * its Mission Status Responses. Absent, none.
   */
  disclose?: readonly string[];
  /**
   * @spec mission-base#management (W2 slice 4, D1441 B, D1447): the grant
   * types this client's own registration lists at the token endpoint.
   * `client_credentials` alone may be listed: it is how a reader obtains an
   * endpoint token for a signed read at the Mission Record endpoint. Absent,
   * none: a deployment's record policy, or the server enabling the grant,
   * never adds it to a registration.
   */
  grant_types?: readonly "client_credentials"[];
}

export interface BuiltAs {
  provider: Provider;
  kernel: MissionKernel;
  /** AROP Deferred Token Response store (drive open/approve/deny headlessly). */
  deferrals: DeferralStore;
  /**
   * @spec expansion — the DTR deferred-completion store for Mission EXPANSION
   * (drive open/approve/deny headlessly, mirroring `deferrals`).
   */
  expansionDeferrals: ExpansionDeferralStore;
  /** @spec expansion#policy-probing (#1177): the expansion rate limiter this assembly applies. */
  expansionRateLimiter: ExpansionRateLimiter;
  /** @spec authority-server#join-assertion (#1454): the Join Assertion endpoint, where the deployment serves one. */
  joinAssertions?: JoinAssertionService;
  /**
   * @spec deferred-approval#deferred-approval: the Deferred Mission Approval
   * store, present exactly where the `deferred-approval` capability is on.
   * Exposed so a test can drive the issuer side (a policy completion, a
   * denial) and observe pending approvals.
   */
  missionApprovalDeferrals?: MissionApprovalDeferralStore;
  /**
   * @spec request-provenance#replay (#1963): the `mission-request-provenance`
   * replay store, present exactly where the type is enabled: by default the
   * {@link SqliteRequestProvenanceStore} on `kernel.db`. Exposed so a test
   * can observe the pairs and acceptance records it holds.
   */
  requestProvenanceStore?: RequestProvenanceStore;
  /**
   * @spec runtime#input-authority-dependency (#830, D798): the declared
   * authority dependency this assembly gates issuance on, with `governed`
   * answered from this kernel's records, for the deployment's PDP or composed
   * PEP step to evaluate the same dependency from the same observations.
   * Present exactly where the assembly was given one.
   */
  authorityDependency?: AuthorityDependencyEnforcement;
  /**
   * @spec runtime#input-authority-dependency (#830, D798): the reconciler
   * of a declared dependency under lifecycle-mediated enforcement. Present
   * exactly where the declaration declares it.
   */
  authorityReconciler?: AuthorityReconciler;
  /** Stops the declared dependency's scheduled source reads and reconciliation passes; present with the dependency. */
  stopAuthorityDependency?: () => void;
  /**
   * @spec expansion#creation-idempotency — the creation-idempotency store
   * (observe recorded operations; perturb delivery artifacts in tests).
   */
  creationIdempotency: CreationIdempotencyStore;
  issuer: string;
  /** @spec #831: whether this AS signs with a key ring's durable keys or with keys generated at this boot. */
  signingKeyMode: "ring" | "ephemeral";
  /**
   * @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409):
   * whether this assembly can give a Mission the `none` renewal form: a
   * registered client receives no refresh tokens and the Mission Record
   * policy lets it end its own Missions (D1411). The ledger capability
   * `base.renewal-none` applies exactly where this is true.
   */
  renewalNoneReachable: boolean;
  agentClientJwk: Record<string, unknown>;
  /**
   * @spec device-authorization#outcomes (#1202, D1121): the trusted,
   * session-specific AS decision to end a pending device session by its
   * `user_code`, for a trusted integration in this process (a fraud or
   * operator signal); never an agent-callable API. See `cancelDeviceSession`.
   */
  cancelDeviceSession: (userCode: string, description?: string) => Promise<DeviceCancellation>;
  /**
   * @spec child-delegation#child-client-identity — the child-actor client's
   * private JWK, so a test can authenticate the child at /token and redeem the
   * child-bound RFC 7523 grant AS ITSELF.
   */
  childClientJwk: Record<string, unknown>;
  /**
   * @spec mission#downgrade-by-omission — the Mission-governed client's private
   * JWK, so a test can push a bare authorization_details request as the
   * governed client and observe the AS-side rejection.
   */
  governedClientJwk: Record<string, unknown>;
  /**
   * @spec mission#authority-sources: the private JWK of `ledger-reconciler`,
   * the client of the shipped `service_owned` source, so a test can drive an
   * agent acting for its own workload principal end to end.
   */
  ledgerReconcilerClientJwk: Record<string, unknown>;
  canonicalResource: string;
  /**
   * @spec id-continuation-assertion — the continuation handle store, exposed so a
   * test/exhibit can seed anchors and handles and observe terminal propagation.
   */
  continuationStore: ContinuationStore;
  /**
   * @spec mission#introspection, mission#delegation-constraints (#869): the
   * token issuance index, which is also the delegation accounting, exposed so
   * a test can model a restart (a lost record) or a truncated chain.
   */
  tokenIssuanceStore: TokenIssuanceStore;
  /**
   * @spec mission-template — the Mission Template store, seeded with one demo
   * read-only reconciliation template. Exposed so the wire PR can dispatch
   * instances (dispatchFromTemplate) and a test/exhibit can inspect templates
   * and dispatch events. Holds no kernel reference (dispatch is a pure function).
   */
  templateStore: TemplateStore;
  /**
   * @spec containment#containment-plane — the issuer-side evidence store holding
   * the protected-event `ingestion` records (accepted AND rejected) and the
   * retained Containment Evidence. Exposed so the later activity-log PR can join
   * these records, and so a test can assert the fail-closed retention.
   */
  issuerEvidence: IssuerEvidenceStore;
  /**
   * @spec containment#protected-events — the config-seeded trusted sources with
   * their PER-BOOT keypairs (D25). Exposed so a test/demo sender can sign a
   * protected-event report with a source's private key.
   */
  protectedEventSources: SeededTrustedSource[];
  /**
   * @spec authority-server#mission-join (#557): whether this assembly armed
   * the dev ordinary-token route with a signer (`devOrdinaryIssuance`). The
   * route mints only when this is true and the `dev-token` capability is
   * enabled, so a deployment that must serve neither (D332) can show this
   * half is off even where the capability gate already refuses.
   */
  devOrdinaryIssuance: boolean;
  /**
   * The capability set this assembly was built with (`adapters/capabilities.ts`).
   * Absent: every capability is on, the full reference provider.
   */
  capabilities?: ReadonlySet<ProviderCapability>;
  /**
   * @spec mission-base#lifecycle, status#as-metadata (W2, D1460 T-F2): the
   * capabilities whose surfaces this assembly serves (`capabilityServed`),
   * beside the configured set above, from the same options its provider
   * mounts them from.
   */
  servedCapabilities: ReadonlySet<ProviderCapability>;
  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"): the suspension
   * scheduler, present exactly where this assembly adopted schedules
   * (`suspensionSchedules`) and serves `suspend`.
   */
  suspensionScheduler?: SuspensionScheduler;
  /**
   * @spec child-delegation#request-processing step 4, expansion#verification-order
   * step 4 (#1326, #1349): what building this assembly revoked from before
   * the acting-client checks existed, and the committed expansions from
   * another client whose successor it could not identify, for the operator.
   */
  startupRemediation: {
    revokedChildren: string[];
    successors: SuccessorRemediation;
    /** #1372: the ceiling-drawdown successors another client requested. */
    drawdownSuccessors: DrawdownRemediation;
  };
}

/** oidc-provider 9.10.0's pushed authorization request lifetime (lib/actions/authorization, MAX_TTL). */
const PUSHED_REQUEST_TTL_S = 60;

/**
 * @spec request-provenance#replay (#939 slice 2a-2, D1119 Q2): how long from
 * acceptance a `mission-request-provenance` acceptance record is kept beyond
 * `exp` plus the clock-skew allowance: the longest chain of pending
 * operations an accepted push can begin. The pushed request's own lifetime,
 * the interaction it opens (with the provider's clock tolerance), a deferred
 * code and the pending approval that code opens, and the skew allowance.
 * Each of those operations still ends at its own lifetime.
 *
 * It also covers the token exchanges (#939 slice 3a): a child creation has no
 * pending step, and an expansion's deferral activates at most
 * `DEFERRAL_EXPIRES_IN` (600 s) after it was opened, before its acceptance
 * committed, which the interaction's lifetime term alone exceeds. Recovering
 * a committed successor after that relies on no record.
 */
export function requestProvenanceAcceptanceRetention(clockSkewSeconds: number, pendingLifetimeS?: number): number {
  return (
    PUSHED_REQUEST_TTL_S +
    INTERACTION_TTL_S +
    PROVIDER_CLOCK_TOLERANCE_S +
    DEFERRED_AUTHORIZATION_CODE_TTL_S +
    (pendingLifetimeS ?? DEFERRAL_EXPIRES_IN) +
    clockSkewSeconds
  );
}

export async function buildAuthorizationServer(opts: {
  issuer: string;
  allowHeadlessAdjudication?: boolean;
  /**
   * @spec mission-template#the-mission-template, approval-governance#activation-policy-commitment
   * — the deployment's Dispatch Policies, keyed by `dispatch_policy.id`: each
   * policy's version and the exact snapshot the issuer evaluates, whose JSON
   * `select_agent` member is the Agent selection rule for a template that
   * lists several Agents. Merged over the demo policies
   * ({@link DEMO_DISPATCH_POLICIES}); a template commits the named policy's
   * digest at consent and Dispatch verifies it before evaluating anything.
   */
  dispatchPolicies?: DispatchPolicies;
  /**
   * @spec runtime#action-approval, mission-template#prohibited-classes
   * (#813): the deployment's action-approval predicate a standing-payment
   * consent renders. Defaults to {@link ACTION_APPROVAL_POLICY}, the shipped
   * declaration the runtime decision policy also reads.
   */
  actionApprovalPolicy?: ActionApprovalPolicy;
  /**
   * @spec mission-template#standing-payment-exception, metering#aggregate-bounds
   * (#813, #816, D830 ruling 7, D877): the read port onto the co-resident
   * PDP's budget counters (`BudgetCounterState`), which the standing-payment
   * consent and successor approval pages render. Required where the
   * `standing-payment-dispatch` capability is on; the deployment wires it.
   */
  budgetExposure?: BudgetExposurePort;
  /**
   * @spec mission-template#standing-payment-exception (#813, #816): the
   * deployment's Enforcement Scope Statement, the one its PDP meters under.
   * Read only under the opt-in `standing-payment-dispatch` capability:
   * construction refuses a Dispatch Policy designating the standing payment
   * whose budget the statement does not declare under `budget_metering` with
   * the Exact profile, the policy's currency and limit, and a `policies`
   * entry equal to the policy's committed `{id, version, digest}`.
   */
  enforcementScopeStatement?: unknown;
  /**
   * @spec approval-governance#activation-policy-commitment — the activation policies the kernel
   * evaluates for a policy-adjudicated child creation, keyed by policy `id`.
   * An Authority Set entry's `child_creation_policy` is verified against them
   * before each child creation. Absent, none is configured.
   */
  activationPolicies?: ActivationPolicyRegistry;
  /**
   * @spec control-plane#deployment-declaration (D27) — the kernel store. The
   * default is in-memory and single-process; a `file` selects the OPT-IN
   * file-backed SINGLE-WRITER store, which is what makes the durable lifecycle
   * outbox and the terminal tombstones survive a restart and lets the recovery
   * test exercise that path. It authorizes no second writer. A `witness`
   * (#250 step 3) adds the recovery witness: the store is held exclusively and
   * opens only when it matches the witness.
   */
  kernelStore?: { file?: string; witness?: string; cookieKeys?: string[] };
  /**
   * @spec control-plane#tombstones, authority-server#join-assertion-artifact
   * (#1560, D770): the deployment's declared post-expiry audit retention, in
   * seconds: the one value this kernel's terminal tombstones, activation policy
   * snapshots and join evidence events compose. Absent, the reusable kernel's
   * default (`DEFAULT_AUDIT_RETENTION_S`, 90 days).
   */
  auditRetentionSeconds?: number;
  /**
   * @spec child-delegation#carryover — override the deployment's Child Mission
   * Carryover configuration (the capability on-switch, the plan cap, the
   * committed exclusion policy, and the external meter/latch seam). Defaults to
   * the config-shipped {@link CHILD_MISSION_CARRYOVER} (D25). A test that
   * exercises a different exclusion policy, a smaller plan cap, or a real
   * external-transfer adapter injects it here.
   */
  childMissionCarryover?: CarryoverConfig;
  /** Independent approver login integration; OAuth interaction cookies never establish this login. */
  approvalSessions?: ApprovalSessionStore;
  /** RFC 8628 Section 5.1 (#1202, D1121): the device verification page's throttle (see the provider's option). */
  deviceVerificationThrottle?: { maxFailures?: number; windowMs?: number; maxAddresses?: number; now?: () => number };
  /**
   * @spec mission#approval-authentication (#1320, D496): the approval
   * surface logs its Approver in as an OpenID Connect relying party to this
   * upstream provider, recording each validated login in `approvalSessions`
   * (required with it). Absent: no login route is served, and only the
   * trusted in-process integration records a login.
   */
  approverLogin?: ApproverLoginOptions;
  /**
   * @spec mission#approval-authentication (#826, D425) — override the
   * published approval-authentication floor. Defaults to the config-shipped
   * {@link APPROVAL_FLOOR}.
   */
  approvalFloor?: ApprovalFloorPolicy;
  /**
   * @spec mission#subject-establishment (#1802): override the config-shipped
   * approve-for policy (each identity's `approves_for`, `config/identity.json`)
   * that the approval page and the decision both read. A test that withdraws
   * an Approver's authority between rendering and decision supplies it here.
   */
  approverApprovesFor?: Map<string, Set<string>>;
  /**
   * @spec approval-governance#triggers (#1470, D597): record a voluntary
   * Approval Governance Record for every `direct` approval, under the direct
   * approval rule built from the approval surface's own floor and
   * eligibility. Default off.
   */
  directApprovalRecording?: boolean;
  /**
   * @spec approval-governance#accountable-assertion, approval-governance#recency-declarations
   * (#1470 slice 2, D626): record a voluntary Approval Governance Record for
   * every policy-adjudicated ceiling drawdown, under a recording rule built
   * from this deployment's drawdown policies, Progressive classification,
   * approval-surface eligibility and catalog, with this recency declaration.
   * Requires `progressive`. Default off.
   */
  ceilingDrawdownRecording?: { recency: DrawdownRecordingRule["recency"] };
  /**
   * @spec mission#intent-submission-evidence — the deployment-GLOBAL
   * policy-required Intent Submission Evidence types (the anti-downgrade
   * hook), unioned per submission with the presenting client's registered
   * `required_intent_evidence_types`. Empty as shipped.
   */
  requiredIntentEvidenceTypes?: string[];
  /**
   * @spec submission-evidence#verification-bounds (#1962) — the verification
   * work one submission's evidence may impose, in units of one signature
   * verification or a step of like cost; past it the submission is refused
   * `invalid_request` before the excess work is done. Absent: 16
   * (`DEFAULT_MAX_EVIDENCE_VERIFICATION_WORK`).
   */
  submissionEvidenceVerificationWork?: number;
  /**
   * @spec request-provenance#verification, request-provenance#replay (#939
   * slice 2a-2, #1963): register the `mission-request-provenance` evidence
   * type on this AS, with this trust configuration (the shape
   * `@mission/demo-data`'s `loadRequestProvenanceConfig` returns).
   * Registered only where `config.enabled` is true. The shipped
   * `config/request-provenance.json` is disabled, so the default is off, and
   * `server.ts` never passes this option (D1151, D1157). The one composition
   * that passes it is the `as-native` target under its opt-in
   * `requestIntake` launch option (`MISSION_REQUEST_INTAKE=1`, #939 slice
   * 2b-2), as D1221 authorizes: it enables the type together with the demo
   * request intake, trusting that intake's one signer under the shipped
   * file's declared bounds.
   *
   * The replay store defaults to {@link SqliteRequestProvenanceStore} on the
   * kernel's database, so the replay history and acceptance records are as
   * durable as the kernel: in memory without a kernel file, kept across a
   * restart with one (D1119 Q5). `store` replaces it, for a test or an
   * explicitly ephemeral demonstration, and only on an in-memory kernel: a
   * supplied store beside a file-backed kernel store refuses construction,
   * since only the kernel's own database survives a restart with it.
   */
  requestProvenance?: { config: RequestProvenanceConfig; store?: RequestProvenanceStore };
  /**
   * @spec txn-authorization#challenge-redemption — the
   * transaction_authorization_endpoint's deployment configuration. The
   * transaction-token signing key is this AS's own per-purpose as-txn key and
   * is filled in here, so callers supply only policy and collaborators.
   */
  transactionAuthorization?: Omit<TxnAuthorizationOptions, "tokenKey" | "tokenKid">;
  /**
   * @spec signals#lifecycle-event — an additional lifecycle-commit subscriber,
   * composed with the Status List republisher so BOTH run on every committed
   * transition. Mission Signals injects its emitter's `onCommit` here to emit a
   * `mission.lifecycle-change` SET per consumer. The AS deliberately does NOT
   * import `@mission/signals`: `@mission/signals` imports `LifecycleCommit` from
   * this package, so an import back would form a package reference cycle; the
   * subscriber is injected instead.
   */
  onLifecycleCommit?: (commit: LifecycleCommit) => void;
  /**
   * @spec id-continuation-assertion — override the trusted Continuation
   * Assertion Issuers of ICAs, each scoped to the RAS audiences it attests for
   * (ICA -02 7.3). Defaults to the AS acting as its own Continuation Assertion
   * Issuer for its own hops, under its as-continuation key only. Tests inject
   * a dedicated issuer key.
   */
  continuationAssertionIssuers?: ContinuationIssuer[];
  /**
   * @spec cross-domain#pre-established-trust (#1166, D510);
   * id-continuation-assertion (ICA -02 5.5.5) — the destination-scoped mapping
   * from each requesting client to its registration at each target Resource
   * AS, the onward grant's `client_id`. Defaults to the deployment's
   * `config/topology.json` `crossDomainClients`; a client and target it does
   * not cover is refused `invalid_target`.
   */
  crossDomainClients?: DestinationClientRegistration[];
  /**
   * @spec id-continuation-assertion — the IdP's finite hop-count limit for
   * every continuation chain (ICA -02 6.3), a positive integer. Defaults to
   * {@link DEFAULT_CONTINUATION_HOP_LIMIT}.
   */
  continuationHopLimit?: number;
  /** Resource -> authoritative AS map. Defaults to the demo cross-domain map. */
  resourceToAs?: (resource: string) => string;
  /** Deterministic audience-local subject resolver. Defaults to a stable digest. */
  subjectResolver?: SubjectResolver;
  /**
   * @spec draft-mcguinness-oauth-mission#per-entry-enforcement — override/extend
   * the AS's actor-type ASSERTION registry (delegate/child-actor client id ->
   * asserted `sub_profile`). Merged OVER the config-shipped {@link ACTOR_PROFILES}
   * (D25). Tests inject the actor identities their child/delegation flows use;
   * production leaves this undefined and relies on config.
   */
  actorProfiles?: Record<string, string>;
  /**
   * @spec resource-access#delegate-eligibility (#1275, D457): the
   * authorization server's delegation-authorization policy, consulted at every
   * delegated issuance for an approved entry whose eligibility defers to it
   * (its ceiling entry carries `delegation` without `allowed_delegates`), and
   * read at each call. Absent, the reference policy denies every delegate.
   */
  delegationPolicy?: DelegationAuthorizationPolicy;
  /**
   * @spec child-delegation#fanout (#1304, D486): the authorization server's
   * child-creation policy, consulted for the child actor at every creation
   * and carryover commit where a justifying parent entry's child-actor
   * eligibility defers to it (its `children` grant derives from one without
   * `allowed_child_actors`), and read at each call. Never asked for an entry
   * whose eligibility is its list. Absent, the reference policy denies every
   * child actor. Distinct from an entry's `child_creation_policy` reference.
   */
  childCreationPolicy?: ChildCreationAuthorizationPolicy;
  /**
   * @spec mission#authorization-derivation: override the config-shipped
   * derivation policy ({@link DERIVATION_POLICY}) the kernel derives every
   * Authority Set under. A deployment (or a test) whose ceiling differs from
   * the shipped one supplies it here, together with `authoritySources` when
   * its source ceilings must change to match.
   */
  derivationPolicy?: DerivationPolicy;
  /**
   * @spec mission#authority-sources: override the config-shipped trusted
   * authority-source catalog ({@link AUTHORITY_SOURCES}) the kernel
   * establishes every Mission's source from. Template consent keeps the
   * shipped catalog.
   */
  authoritySources?: typeof AUTHORITY_SOURCES;
  /**
   * @spec resource-access#resource-contract (#249): override the contract
   * versions the kernel assembles and validates `resource_contract` against.
   * Defaults to the Enforcement Scope Statement's (`RESOURCE_CONTRACTS`).
   */
  resourceContracts?: ResourceContractDeclarations;
  /**
   * @spec mission#introspection (issue #541 P1-4) — TEST-ONLY: inject the AT
   * signing key (a private JWK matching {@link TOPOLOGY.keys.asToken}'s alg)
   * instead of generating one per boot. Lets a test craft adversarial at+jwt
   * fixtures against the strict introspection resolver from ITS OWN retained
   * copy of the private half, without this function ever handing the
   * production signing key back through {@link BuiltAs}. Production callers
   * MUST omit this.
   */
  testTokenSigningJwk?: JWK;
  /**
   * @spec mission#mission-bound-tokens, #831: where the AS's four role keys
   * (`as-token`, `as-status`, `as-txn`, `as-continuation`) come from. A key
   * ring file (`{ ring: path }`, initialized once with `pnpm keys init`)
   * keeps the same material under the same `kid` across restarts; a missing,
   * unreadable or mismatched ring refuses startup and nothing is generated in
   * its place. Absent, or `{ ephemeral: true }`, generates the keys at this
   * boot, as tests and demos do. A deployment entry point chooses explicitly
   * ({@link signingKeysFromEnv}).
   */
  signingKeys?: SigningKeySource;
  /**
   * @spec child-delegation (issue #651) — TEST-ONLY: additional client
   * registrations composed ONTO the config-shipped registry
   * (`config/clients.json`), never replacing an entry of it. A test that needs
   * a registration the demo deliberately does not ship registers it here and
   * signs its own `private_key_jwt` assertions with the private half of the
   * `jwks` it supplies, so this function never hands a shipped client's key
   * back. The motivating cases are child actors a test names in a Child
   * Mission's `child_actor` (a jwt-bearer-only registration's refusal, for
   * one). Production
   * callers MUST omit this.
   */
  testClients?: Record<string, unknown>[];
  /**
   * TEST-ONLY: introspection principals registered beside the shipped ones
   * (config/introspection.json), so a test can stand up a resource server
   * the demo does not ship, such as a misconfigured one whose audience
   * collides with a client identifier (@spec mission#designation, #869).
   * Production callers MUST omit this.
   */
  testIntrospectionPrincipals?: IntrospectionPrincipal[];
  /**
   * @spec mission#designation (#869, D449): the clients a designation may
   * name. Defaults to config/delegation.json; a test names its own.
   */
  designableClients?: readonly string[];
  /**
   * @spec cross-org-delegation#projection-exchange — destination Resource AS
   * configuration for Chain acceptance (federation trust, principal mapping,
   * local ceiling, evidence sink). Absent = the exchange is refused.
   */
  crossOrg?: CrossOrgOptions;
  /**
   * @spec issuance-grant#effective-set-projection (#617 review 1) — override
   * the Effective Authority Set resolution seam. Defaults to the kernel this
   * function builds. A deployment whose authority source is remote (a MAS
   * Mission Status client) injects it here and raises
   * {@link SourceUnavailableError} for the TRANSIENT class, which the token
   * endpoint refuses `temporarily_unavailable` (HTTP 503) without consuming the
   * presented grant or refresh token.
   */
  authoritySource?: EffectiveAuthoritySource;
  /** The `Retry-After` seconds stamped on a `temporarily_unavailable`. */
  stateRecoveryRetryAfter?: number;
  /**
   * @spec RFC 9449 Section 11.1 — the token endpoint's DPoP proof replay
   * cache. Defaults to a bounded in-memory one; a test of the cache's bound
   * (#1173, D375) injects a smaller one.
   */
  dpopProofReplay?: DpopProofReplay;
  /**
   * @spec status#security-considerations (#1686): the per-consumer limit on
   * the Mission Status operation. Defaults to DEFAULT_MISSION_STATUS_RATE_LIMIT.
   */
  missionStatusRateLimit?: MissionStatusRateLimit;
  /**
   * @spec authority-server#mission-join (#557) — DEV ONLY: serve
   * `POST /dev/ordinary-token`, which mints an ORDINARY DPoP-bound access
   * token (a `scope`, the join route's audience, no `mission` claim) on a
   * registered service token's authority. The MAS Join acts under exactly
   * that credential class and nothing else here issues one, so the demo
   * stack turns it on to have a credential to present. Absent (the default):
   * no such route exists.
   */
  devOrdinaryIssuance?: boolean;
  /**
   * @spec mission#authority-proposal (#1531, D741): the resources this AS
   * treats as Mission-governed, by the deployment's classification or by
   * protected resource metadata it has authenticated. Default: the shipped
   * `config/governed-resources.json`.
   */
  governedResources?: GovernedResourcePolicy;
  /**
   * TEST-ONLY (#1531, D741): enable the `client_credentials` grant so a test
   * can exercise the governed-resource rule on it. The reference implements
   * no client-credentials issuance; production callers MUST omit this.
   */
  testClientCredentials?: boolean;
  /**
   * TEST-ONLY (D1470): require a DPoP nonce (RFC 9449 Section 8) at the token
   * endpoint, so a test can exercise the `use_dpop_nonce` challenge on every
   * grant. Production callers MUST omit this.
   */
  testDpopNonces?: boolean;
  /** Enable the base record endpoint and require bounded Mission requests at PAR. */
  missionRecords?: import("./adapters/mission-record.js").RecordPolicy;
  /**
   * @spec mission-base#requesting, mission-base#metadata (#2095, D1415): the
   * Mission documents a Mission Record assembly implements, and whether it
   * accepts a base-only Mission request ({@link MissionLayers}). Default
   * `intent-required`, which every existing assembly keeps. Any other value
   * needs `missionRecords`. A configuration that accepts a base-only request
   * records no direct approval (`directApprovalRecording`), whose record
   * commits each Mission's intent anchor. `base-only` implements the base
   * alone, so it is refused beside a capability that adds a creation path
   * taking a Submission envelope, a Progressive ceiling offer, and a record
   * policy that discloses `approval_event_id` (Commitments).
   */
  missionLayers?: MissionLayers;
  /**
   * @spec mission-base#exchange (Stage 3 W1a RC4, D1424): the same-Mission
   * Token Exchange admits a request with no DPoP proof from an authenticated
   * confidential client for a subject token that is not sender-constrained,
   * and issues a Bearer token ({@link AdapterOptions.bearerTokenExchange}).
   * Default off; the base-only interoperability configuration turns it on.
   */
  bearerTokenExchange?: boolean;
  /**
   * @spec runtime#input-authority-dependency (#830, D798): a declared
   * authority dependency (config/authority-dependencies.json) and the
   * identity-state resolver that observes it. Every issuance gate consults it
   * beside the `active` check: the approval decision refuses `access_denied`
   * and a derivation (code redemption, refresh before its refresh token is
   * consumed, token exchange, child and expansion) refuses `invalid_grant`,
   * each within the declared bound and failing closed when no acceptable
   * observation remains. `refreshIntervalMs` re-reads the source on that
   * period, outside any store transaction; absent, the caller refreshes.
   * Absent, no dependency is gated.
   */
  authorityDependency?: {
    declaration: AuthorityDependencyDeclaration;
    resolver: AuthorityDependencyResolver;
    evidence?: AuthorityDependencyEvidence;
    now?: () => number;
    refreshIntervalMs?: number;
    /**
     * Under lifecycle-mediated enforcement (the declaration's
     * `enforcement.lifecycle`), the reconciler's period: a pass reads the
     * source and commits `suspend` or `revoke` through the lifecycle
     * operations (`AuthorityReconciler`). Absent, the caller runs passes.
     */
    reconcileIntervalMs?: number;
  };
  /**
   * @spec discharge#discharge-authority — additional service-token principals and
   * their scopes, merged OVER the shipped dev token (which carries both
   * `mission_lifecycle` and `mission_discharge`) where the deployment sets no
   * record policy; under the record policy only these are loaded (D1466), and
   * the development Lifecycle route is not served (D1468). A test registers a
   * lifecycle-only token to prove the two grants do not imply one another.
   */
  serviceTokenPrincipals?: Record<string, ServiceTokenPrincipal>;
  /**
   * @spec authority-server#join-disclosure (#818; #1591, D708): the PEPs and
   * PDPs enrolled for each enforcement scope, keyed by the authenticated
   * caller's identifier (the `client_id` of a client reading at the Mission
   * Record endpoint or requesting a Join Assertion), each with its roles
   * (PEP, PDP, or both) and the Status `audience` values it is enrolled for.
   * Join Disclosure and a Join Assertion's `audience` take the PDP role;
   * join-assertion visibility takes either. Deployment configuration the MAS
   * holds; absent (the default), no caller is enrolled and no Status
   * response discloses the Mission's `subject` or `client_id`. An enrollee
   * holding no role, or an unknown one, refuses the build.
   */
  joinEnrollment?: JoinEnrollmentConfig;
  /**
   * @spec authority-server#join-assertion (#1454): serve the MAS's Join
   * Assertion endpoint, advertised as `mission_join_assertion_endpoint`, with
   * the deployment's acting-token establishment and join evaluation. Absent
   * (the default), the endpoint is neither served nor advertised.
   */
  joinAssertions?: JoinAssertionDeployment;
  /**
   * @spec status#lifecycle-authorization: the grants bound to a client that
   * authenticates to the Mission Lifecycle endpoint by private-key JWT, keyed by
   * `client_id`, each a grant list or the grants with the deployment's policy
   * for them (#1535): the operations and the Missions `mission_lifecycle`
   * reaches for that client. Absent (the default), no client holds any.
   */
  lifecycleClientGrants?: Record<string, LifecycleClientGrants>;
  /**
   * @spec status#lifecycle-authorization, status#mission-status-authentication:
   * dedicated Lifecycle clients a deployment registers, each with the PUBLIC
   * half of its own signing key (the private half stays at the client) and the
   * lifecycle grants bound to it. Registered beside the shipped clients, never
   * in place of one; no other client gains a lifecycle grant. Absent (the
   * default), none is registered.
   */
  lifecycleClients?: LifecycleClientRegistration[];
  /**
   * @spec status#lifecycle-authorization: require the distinct
   * `mission_resume` grant, beside `mission_lifecycle`, for a direct `resume`
   * and for scheduling one. Absent (the default), `mission_lifecycle` alone
   * authorizes both.
   */
  distinctResumeGrant?: boolean;
  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"): adopt
   * `suspend_until` and `on_expiry` and run the suspension scheduler that
   * applies them, on the given timers (the process's own by default). Absent
   * (the default), a schedule is refused `invalid_request` and no scheduler
   * runs. Ignored where `suspend` is not served (`lifecycle-extended` off).
   */
  suspensionSchedules?: { timers?: ScheduleTimers };
  /**
   * @spec mission-base#approval (#2095): the scheduled sweep of expired kernel
   * state (`MissionKernel.sweepExpired`): it runs every `intervalMs`
   * ({@link DEFAULT_SWEEP_INTERVAL_MS} by default) on `timers` (an
   * unreferenced process interval by default) from the AS's start until its
   * kernel closes.
   */
  expirySweep?: { intervalMs?: number; timers?: SweepTimers };
  /**
   * @spec mission-base#approval, commitments#approval-event (#2095): the keys
   * the provider signs its interaction, resume and session cookies with, the
   * first signing and each verifying. Absent, 32 random bytes generated at
   * each start: what those cookies name is held in memory and does not
   * survive a restart.
   */
  cookieKeys?: Array<string | Buffer>;
  /**
   * The kernel's clock. Absent, the system clock. A test drives a schedule's
   * deadline or a Mission's expiry with a controlled one.
   */
  now?: () => Date;
  /**
   * @spec discharge#discharge-authority — the issuer-held discharge-authority
   * policy handed to the kernel: which principals may assert which
   * `event_type`, resolved through a condition's `discharge_authority` value or
   * the baseline mapping. Absent (the default) FAILS CLOSED: no condition can
   * enter a record and no discharge is ever authorized.
   */
  dischargeAuthority?: DischargeAuthorityPolicy;
  /** @spec discharge#discharge-idempotency — event-dedup retention override (seconds). */
  dischargeEventRetentionSeconds?: number;
  /**
   * @spec mission#scope-projection — override the scope-projection mapping.
   * Defaults to the config-shipped {@link SCOPE_PROJECTION}. Read at every
   * Mission-bound issuance, so a test that replaces an audience's entry (or
   * bumps its `version`) observes the next issuance under the new mapping.
   * Its audiences are also read at each approval or consent event and
   * retained as each entry's original approved audience (#1503 finding 7,
   * D733), so adding an audience later extends neither an existing Mission
   * nor one later derived from its authority.
   */
  scopeProjection?: ScopeProjectionMapping;
  /**
   * @spec mission#transformation-capabilities, resource-access#qualified-narrowing
   * (#1377, D1025): the transformation capabilities this server declares per
   * supported type, emitted in the type's metadata entry, and the resolved
   * `narrowing` declaration every narrowing site applies. Absent: the shipped
   * `transformation-capabilities.json`.
   */
  transformationCapabilities?: TransformationCapabilities;
  /**
   * @spec mission#other-types, mission#transformation-capabilities (#2019):
   * deployment-defined `authorization_details` types supported beside
   * `mission_resource_access`, each with its metadata entry and documented
   * definition, declaring no transformation capability. Each is advertised in
   * `authorization_details_types_supported` and the types metadata endpoint,
   * accepted in an authority proposal and a token request, and carried as
   * approved. Absent: `mission_resource_access` alone, the shipped server.
   */
  additionalAuthorizationDetailsTypes?: DeploymentDefinedTypes;
  /**
   * The deployment's enabled capabilities (`adapters/capabilities.ts`).
   * Absent: every capability is on, which is the full reference assembly. A
   * disabled capability refuses with its path's standard error, and with
   * child delegation off the child client is not registered.
   */
  capabilities?: ReadonlySet<ProviderCapability>;
  /**
   * @spec progressive#in-ceiling-expansion: select the policy-adjudicated
   * drawdown path, with the bounds the Mission Deployment Profile publishes.
   * Absent (the default), no drawdown is adjudicated by policy.
   */
  progressive?: ProgressiveDrawdownOptions;
  /**
   * @spec approval-governance#governed-policy: the `governed_policy`
   * standing-consent basis: the consented roots this issuer holds and the
   * humans authorized to approve each. Trusted deployment configuration.
   * Absent (the default), no consent is recorded and nothing activates under
   * that basis.
   */
  governedPolicyApproval?: GovernedPolicyApprovalConfig;
  /**
   * @spec deferred-approval#pending-staleness, deferred-approval#queue-pressure,
   * deferred-approval#policy-completion: Deferred Mission Approval's settings,
   * read where the `deferred-approval` capability is on: the pending lifetime
   * (seconds), the per-client queue bound, the model hook a governed policy
   * consults, and what a policy evaluation that does not authorize
   * activation leaves. This assembly serves no review surface for a human
   * `direct` approval, so that outcome defaults to `deny`; `await_human`
   * leaves the approval pending until its lifetime ends.
   */
  deferredApproval?: {
    pendingLifetimeS?: number;
    maxPendingPerClient?: number;
    onPolicyRefusal?: "await_human" | "deny";
    modelAdvisor?: ModelAdvisor;
  };
  /**
   * @spec expansion#policy-probing (#1177): the per-predecessor, per-client
   * bound on expansion requests, `max` per `windowSeconds`. Default
   * {@link DEFAULT_EXPANSION_RATE_LIMIT}.
   */
  expansionRateLimit?: { max: number; windowSeconds: number };
}): Promise<BuiltAs> {
  // @spec mission-base#approval, approval-governance#assertion-authority
  // (#2095): a recorded direct approval asserts a human decision on the
  // approval surface, and a headless approval service's decision is not one.
  // The two are refused together, before any key, store or recovery is
  // touched, until the record can represent a service decision.
  if (opts.allowHeadlessAdjudication && opts.directApprovalRecording) {
    throw new Error(
      "directApprovalRecording cannot be combined with allowHeadlessAdjudication: a direct approval record asserts a human decision, which a headless approval service does not make",
    );
  }
  // @spec mission-base#requesting, mission-base#metadata (#2095, D1415): a
  // configuration refusal, before any key, store or recovery is touched.
  const layers = layersOf(opts);
  if (layers !== "intent-required" && !opts.missionRecords) {
    throw new Error(`missionLayers ${layers} needs missionRecords: a base-only Mission request is a Mission Record request`);
  }
  if (acceptsBaseOnly(layers) && opts.directApprovalRecording) {
    throw new Error(
      "directApprovalRecording cannot be combined with base-only Mission requests: a direct approval record commits the Mission's intent anchor, which a Mission without a Mission Intent has none of",
    );
  }
  if (!implementsLayers(layers)) {
    const paths = INTENT_DIRECT_SUBMISSION_CAPABILITIES.filter((c) => capabilityEnabled(opts, c));
    if (paths.length > 0) {
      throw new Error(`missionLayers base-only implements no Mission Intent, which the creation paths of ${paths.join(", ")} take`);
    }
    if (opts.progressive) throw new Error("missionLayers base-only offers no Progressive ceiling, which is keyed on a Mission Intent");
    if (opts.missionRecords?.clients.some((c) => c.approvalEvent === true)) {
      throw new Error("missionLayers base-only implements no Commitments, whose approval_event_id the record policy would disclose");
    }
    // @spec commitments#disclosure, mission-base#disclosure (#2095, D1417
    // call 2): and no surface whose response carries the Commitments anchor
    // (`authority_hash`): the cross-organization chain's tokens and the
    // Join Assertion.
    if (capabilityEnabled(opts, "cross-org")) {
      throw new Error("missionLayers base-only implements no Commitments, whose authority_hash the cross-organization chain carries");
    }
    if (opts.joinAssertions) {
      throw new Error("missionLayers base-only implements no Commitments, whose authority_hash a Join Assertion carries");
    }
  }
  // @spec progressive#in-ceiling-expansion, mission#approval-authentication
  // (#1255): a configuration refusal, before any key, store or recovery is
  // touched. A drawdown mapping that disagrees with the approval floor does not start.
  const noProgressiveForRecording = (): never => {
    throw new Error("ceilingDrawdownRecording requires progressive: there is no drawdown to record without it");
  };
  const progressive = opts.progressive
    ? validateProgressiveDrawdownOptions(opts.progressive, opts.approvalFloor ?? APPROVAL_FLOOR)
    : undefined;
  // @spec request-provenance#replay (D1119 Q5, #1963): with a file-backed
  // kernel store, the type's replay history and acceptance records must
  // survive a restart with the kernel, so they live on the kernel's own
  // database. A supplied store is not that database (it does not exist yet),
  // so beside a kernel file it refuses, before anything is opened: a restart
  // would forget its pairs and accept an unexpired assertion again.
  const requestProvenance = opts.requestProvenance?.config.enabled === true ? opts.requestProvenance : undefined;
  if (requestProvenance?.store && opts.kernelStore?.file) {
    throw new Error(
      "mission-request-provenance on a file-backed kernel store keeps its replay history and acceptance records on the kernel's database: a supplied replay store does not survive a restart with the kernel (D1119 Q5, #1963)",
    );
  }
  // Per-purpose keys on one jwks_uri (@spec mission#as-metadata; matrix D39):
  // as-token signs tokens, as-status signs Status responses, as-txn signs
  // txn-bound single-use approval tokens (AROP Transaction Challenge), and
  // as-continuation signs the continuation ID-JAG (an identity grant gets its
  // own signing key, discoverable on the AS jwks_uri AND trusted by the RAS).
  const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
  // @spec #831: this process's boot identity, carried by single-use artifacts
  // whose consumption is recorded only in memory (AdapterOptions.processBootId).
  const processBootId = randomBytes(12).toString("base64url");
  // @spec mission#introspection (issue #541 P1-4) — the AT signing key is the
  // ONE key a test legitimately needs the private half of, to craft
  // adversarial at+jwt fixtures against the strict introspection resolver
  // (missing claims, wrong issuer, narrowed authorization_details, ...).
  // Rather than exporting the production private key from BuiltAs (handing
  // every in-process consumer the root key needed to mint arbitrary access
  // tokens), a test MAY inject its OWN key here; production callers omit
  // `testTokenSigningJwk` and get the usual per-boot generated key (D25).
  // The test keeps its own copy of what it injected; nothing signing-capable
  // is ever returned from this function.
  // @spec #831: the four role keys, from a key ring (durable across
  // restarts) or generated at this boot. A ring never falls back to
  // generation, and a test-injected token key belongs to ephemeral keys only.
  const keySource: SigningKeySource = opts.signingKeys ?? { ephemeral: true };
  const roleConfig = { asToken, asStatus, asTxn, asContinuation };
  if ("ring" in keySource && opts.testTokenSigningJwk) {
    throw new SigningKeyRingError("testTokenSigningJwk cannot be combined with a key ring");
  }
  const ringState =
    "ring" in keySource
      ? await loadSigningKeyRingState(keySource.ring, opts.issuer, roleConfig, keySource.bindings ? { bindings: keySource.bindings } : {})
      : { keys: await generateEphemeralSigningKeys(roleConfig) };
  const signing = ringState.keys;
  // @spec #831 B2: each role signs under its active generation's `kid`; the
  // jwks_uri publishes every role's live set (pending, active and overlap
  // generations), and the AS's own verifiers accept a role's active and
  // overlap generations. A generation withdrawn as compromised is in none.
  let tokenPrivateKey: CryptoKey = signing.asToken.privateKey;
  let tokenJwk: Record<string, unknown> = signing.asToken.privateJwk;
  let tokenKid = signing.asToken.kid;
  let tokenPublished = signing.asToken.published;
  let tokenVerification = signing.asToken.verification;
  if (opts.testTokenSigningJwk) {
    const injected = { ...opts.testTokenSigningJwk, kid: asToken.kid, alg: asToken.alg, use: "sig" };
    tokenPrivateKey = (await importJWK(injected as JWK, asToken.alg)) as CryptoKey;
    tokenJwk = injected;
    tokenKid = asToken.kid;
    tokenPublished = [publicJwkOf(injected as JWK)];
    tokenVerification = tokenPublished;
  }
  const statusKeys = { privateKey: signing.asStatus.privateKey, kid: signing.asStatus.kid };
  // @spec status#historical-key-set (#831 B3): the Status role's generations
  // withdrawn as compromised, signed once here, at boot, under the active
  // Status key (after a Status compromise, its replacement).
  const historicalKeySet = await signHistoricalKeySet({
    issuer: opts.issuer,
    withdrawn: signing.asStatus.withdrawn,
    signer: { key: signing.asStatus.privateKey, kid: signing.asStatus.kid, publicJwk: signing.asStatus.publicJwk },
    now: new Date(),
  });
  const txnKeys = { privateKey: signing.asTxn.privateKey, kid: signing.asTxn.kid };
  const continuationKeys = { privateKey: signing.asContinuation.privateKey, kid: signing.asContinuation.kid };

  const agent = await seedAgentClient();
  const child = await seedChildClient();
  // @spec mission#downgrade-by-omission — the Mission-governed demo client:
  // registered so the AS-side anti-downgrade hook is exercisable end to end.
  const governed = await seedGovernedClient();
  // @spec mission#authority-sources: the agent acting for its own workload
  // principal, the client of the shipped `service_owned` source.
  const ledgerReconciler = await seedLedgerReconcilerClient();
  // @spec child-delegation (issue #651) — TEST-ONLY registrations compose ONTO
  // the shipped registry. A duplicate `client_id` would SHADOW a shipped
  // registration rather than add to it (silently widening what the demo
  // ships), so it is refused outright.
  const shippedClientIds = new Set([agent, child, governed, ledgerReconciler].map((c) => c.metadata.client_id));
  for (const testClient of opts.testClients ?? []) {
    const id = String(testClient.client_id);
    if (shippedClientIds.has(id)) {
      throw new Error(`testClients MUST NOT redefine the config-shipped client ${id}`);
    }
  }
  // @spec status#lifecycle-authorization: a dedicated Lifecycle client is a
  // private-key-JWT registration holding only the lifecycle grants the
  // deployment binds to it, and at /token only the grant types its own
  // registration lists (W2 slice 4, D1447): none, or `client_credentials`.
  const lifecycleClientMetadata = (opts.lifecycleClients ?? []).map((c) => {
    if (shippedClientIds.has(c.client_id)) {
      throw new Error(`lifecycleClients MUST NOT redefine the config-shipped client ${c.client_id}`);
    }
    if (c.jwks.keys.length === 0 || c.jwks.keys.some((k) => Object.hasOwn(k, "d"))) {
      throw new Error(`lifecycleClients: ${c.client_id} registers public keys only, at least one`);
    }
    const grantTypes = c.grant_types ?? [];
    if (!Array.isArray(grantTypes) || grantTypes.some((g) => g !== "client_credentials")) {
      throw new Error(`lifecycleClients: ${c.client_id} may list only the client_credentials grant type`);
    }
    return {
      client_id: c.client_id,
      client_name: c.client_name,
      grant_types: [...new Set(grantTypes)],
      response_types: [],
      redirect_uris: [],
      token_endpoint_auth_method: "private_key_jwt",
      token_endpoint_auth_signing_alg: "ES256",
      jwks: c.jwks,
    } as Record<string, unknown>;
  });
  const lifecycleClientGrants: Record<string, LifecycleClientGrants> = {
    ...(opts.lifecycleClientGrants ?? {}),
    ...Object.fromEntries(
      (opts.lifecycleClients ?? []).map((c) => [
        c.client_id,
        c.operations === undefined && c.missions === undefined && c.disclose === undefined
          ? c.grants
          : {
              grants: c.grants,
              ...(c.operations !== undefined ? { operations: c.operations } : {}),
              ...(c.missions !== undefined ? { missions: c.missions } : {}),
              ...(c.disclose !== undefined ? { disclose: c.disclose } : {}),
            },
      ]),
    ),
  };
  // @spec containment#protected-events — the trusted protected-event source
  // registry: config seeds kid+alg per source (D25), the ES256 keypair is
  // generated per boot. The registry resolves the report's payload `source`
  // IDENTITY to its public verify key + trusted event types; the seeded array is
  // exposed on BuiltAs so a demo/test sender can sign with the private half.
  const seededSources = await seedTrustedSources();
  const protectedEventSources = new Map<string, ProtectedEventSource>();
  for (const s of seededSources) {
    protectedEventSources.set(s.source, {
      key: (await importJWK(s.publicJwk as JWK, s.alg)) as CryptoKey,
      eventTypes: new Set(s.event_types),
      advisory: s.advisory,
    });
  }
  // @spec containment#containment-plane — the issuer-side evidence store: holds
  // the ingestion records (accepted AND rejected) and the retained Containment
  // Evidence (previously discarded at the lifecycle contain handler).
  const issuerEvidence = new IssuerEvidenceStore();
  // The Status List republisher subscribes to the kernel's lifecycle-commit
  // hook. It is created after the kernel closes over it, but onLifecycleCommit
  // only fires at runtime (post-construction), so the forward reference is safe;
  // the publisher takes a build thunk, never the kernel, to avoid an import cycle.
  let statusListPublisher: StatusListPublisher | undefined;
  const tokenIssuanceStore = new TokenIssuanceStore();
  // @spec mission-template — the Mission Template store, seeded with one demo
  // read-only reconciliation template. Independent of the kernel (dispatch is a
  // pure function over both); the wire PR calls dispatchFromTemplate.
  const templateStore = new TemplateStore();
  const dispatchPolicies: DispatchPolicies = { ...DEMO_DISPATCH_POLICIES, ...(opts.dispatchPolicies ?? {}) };
  // @spec mission#authority-sources — template consent establishes the
  // template's authority source from the SAME trusted catalog the kernel uses,
  // so a dispatched instance inherits a source this deployment actually
  // declares.
  // The approval-authentication floor policy: the boot seed's write test, the
  // approval surface and, where approvals are recorded, the rule each record
  // names read its classification (D37, D1498).
  const approvalFloor = opts.approvalFloor ?? APPROVAL_FLOOR;
  createTemplate(templateStore, demoReconciliationTemplate(opts.issuer) as never, {
    // @spec mission#authority-sources (#829, #827): bound to the same issuer
    // and deployment the kernel below binds its catalog to, so consent holds
    // the approver to the one namespace the kernel recognizes and resolves
    // for the one deployment it serves.
    authoritySourceCatalog: bindAuthoritySourceCatalog(AUTHORITY_SOURCES as never, opts.issuer, opts.issuer),
    capabilityResolver: trustedCapabilityResolver(),
    dispatchPolicies,
    // @spec resource-access#resource-contract (#249, D875): the declarations the
    // kernel below reads, so the seeded ceiling is assembled as a consent's is.
    resourceContracts: opts.resourceContracts ?? RESOURCE_CONTRACTS,
    // @spec mission#transformation-capabilities (D733): the same trusted
    // mapping the kernel below reads, retained at this consent.
    entryAudiences: (entries) =>
      entries.map((entry) =>
        mappedAudiences(opts.scopeProjection ?? SCOPE_PROJECTION, entry, opts.additionalAuthorizationDetailsTypes),
      ),
    // @spec mission-template#prohibited-classes (#813): the boot seed is no
    // human consent at the approval floor, so under the capability a seed
    // whose Dispatch Policy designates the standing payment refuses startup.
    ...(capabilityEnabled(opts, "standing-payment-dispatch") ? { standingPayment: {} } : {}),
    // @spec mission#approval-authentication (D37, D1498): Bob self-consents
    // this read-only ceiling, so its write test reads the floor classification;
    // with none every entry would be write-bearing.
    approvalFloor,
  });
  // Forward reference to the provider (assigned after buildProvider, like
  // statusListPublisher). Captured by the scheduled-termination subscriber in
  // the fan-out so it can destroy the Mission's grant; undefined until
  // construction completes, and no lifecycle commit fires before then.
  let terminalProvider: Provider | undefined;
  // @spec discharge#discharge-idempotency, control-plane#tombstones (issue
  // #250, owner review) — the EFFECTIVE discharge retention, derived once here
  // and used both for the composed tombstone horizon below and for the
  // discharge event store the kernel builds. Composing the default constant
  // while handing the store a larger configured value would leave the detailed
  // tombstone horizon short of the retry window this deployment declared.
  const dischargeEventRetentionSeconds =
    opts.dischargeEventRetentionSeconds ?? DEFAULT_DISCHARGE_EVENT_TTL_S;
  // @spec status#mission-lifecycle-endpoint ("Operations"): the suspension
  // scheduler runs only where schedules are adopted and `suspend` is served.
  // Created after the kernel; it joins the fan-out below by forward reference,
  // like the Status List republisher.
  const schedulesAdopted =
    opts.suspensionSchedules !== undefined && capabilityEnabled(opts, "lifecycle-extended");
  let suspensionScheduler: SuspensionScheduler | undefined;
  // The approval surface's eligibility and floor: given to the adapter and,
  // where direct approvals are recorded, the rule each record names (#1470).
  const approverApprovesFor = opts.approverApprovesFor ?? new Map(USERS.map((u) => [u.sub, new Set(u.approves_for)]));
  const knownSubjects = new Set([...USERS.map((u) => u.sub), ...AUTHORITY_SOURCES.entries.flatMap((e) => e.principals ?? [])]);
  const approverRoleSubs = new Set(USERS.filter((u) => u.roles.includes("approver")).map((u) => u.sub));
  // @spec runtime#input-authority-dependency (#830, D798): the issuance
  // gates' dependency check, over the resolver's cached observation.
  const dependency = opts.authorityDependency;
  const dependencyNow = dependency?.now ?? (() => Date.now());
  // @spec runtime#state-freshness (#830): a composition may run the declared
  // observation path faster than its external-change bound states, never
  // slower.
  const declaredBound = dependency?.declaration.external_change_bound;
  if (declaredBound) {
    const periods = [
      ["refreshIntervalMs", dependency?.refreshIntervalMs, declaredBound.detection_period_seconds],
      ["reconcileIntervalMs", dependency?.reconcileIntervalMs, declaredBound.reconciliation_period_seconds],
    ] as const;
    for (const [option, intervalMs, periodSeconds] of periods) {
      if (intervalMs !== undefined && periodSeconds !== undefined && intervalMs > periodSeconds * 1000) {
        throw new Error(`authorityDependency.${option} ${intervalMs} exceeds the declared period of ${periodSeconds} s`);
      }
    }
  }
  const authorityDependencyGate: ConstructorParameters<typeof MissionKernel>[0]["authorityDependencyGate"] = dependency
    ? (candidate, surface) => {
        if (!(dependency.declaration.governs.authority_sources as readonly string[]).includes(candidate.authoritySource)) return undefined;
        const nowMs = dependencyNow();
        const evaluated = evaluateAuthorityDependency(dependency.declaration, dependency.resolver.view(candidate.subject), {
          clientId: candidate.clientId,
          nowMs,
        });
        if (evaluated.ok) return undefined;
        dependency.evidence?.record({
          enforcer: "as",
          dependency: dependency.declaration.id,
          failure: evaluated.failure,
          ...(candidate.mission ? { mission: candidate.mission } : {}),
          subject: candidate.subject,
          client: candidate.clientId,
          action: surface,
          ...(evaluated.observedAt !== undefined ? { observed_at: evaluated.observedAt } : {}),
          at: new Date(nowMs).toISOString(),
        });
        return { failure: evaluated.failure };
      }
    : undefined;
  // The observation path's schedules, stopped together (`stopAuthorityDependency`).
  const dependencyTimers: ReturnType<typeof setInterval>[] = [];
  if (dependency?.refreshIntervalMs !== undefined) {
    // Re-read the source on its period, outside any store transaction; an
    // unref'd timer never keeps the process alive.
    const timer = setInterval(() => void dependency.resolver.refresh(), dependency.refreshIntervalMs);
    timer.unref();
    dependencyTimers.push(timer);
  }
  const transformationCapabilities = opts.transformationCapabilities ?? TRANSFORMATION_CAPABILITIES;
  // @spec request-provenance#verification, request-provenance#replay (#1963):
  // this AS's own evidence types. The map is handed to the kernel now and
  // the type registered into it once the kernel's database exists, below:
  // the kernel reads the map at each call, and nothing calls before then.
  const submissionEvidenceTypes = new Map<string, IntentSubmissionEvidenceType>();
  // The client registrations this assembly serves: the provider's, and the
  // kernel's renewal decision reads them (below).
  const clientRegistrations: Record<string, unknown>[] = [
    agent.metadata,
    // The child actor is also the demo templates' selected Agent, which
    // redeems a Dispatch Handoff (@spec mission-template#dispatch-handoff),
    // and the shipped same-Mission delegate (@spec mission#delegation, #869).
    ...(capabilityEnabled(opts, "child-delegation") ||
    capabilityEnabled(opts, "templates") ||
    capabilityEnabled(opts, "delegation")
      ? [child.metadata]
      : []),
    governed.metadata,
    ledgerReconciler.metadata,
    ...(opts.testClients ?? []),
    ...lifecycleClientMetadata,
  ];
  const kernel = new MissionKernel({
    capabilityResolver: trustedCapabilityResolver(),
    issuer: opts.issuer,
    // @spec resource-access#qualified-narrowing (#1377, D1025): derivation and
    // every later narrowing apply the declared capability.
    narrowing: transformationCapabilities.narrowing,
    transformationCapabilities,
    ...(opts.additionalAuthorizationDetailsTypes ? { deploymentTypes: opts.additionalAuthorizationDetailsTypes } : {}),
    ...(authorityDependencyGate ? { authorityDependencyGate } : {}),
    // @spec mission#transformation-capabilities (#1503 finding 7, D733): the
    // trusted entry-to-audience mapping (the same mapping the provider reads
    // at every issuance), read at each approval or consent event and
    // retained; a derived record inherits instead.
    // @spec mission-base#subset condition 3 (Stage 3 W1a RC1, D1424): an entry
    // of a deployment-defined type by the audiences its `locations` name.
    entryAudiences: (entry) =>
      mappedAudiences(opts.scopeProjection ?? SCOPE_PROJECTION, entry, opts.additionalAuthorizationDetailsTypes),
    policy: (opts.derivationPolicy ?? DERIVATION_POLICY) as never,
    // @spec derivation-limits#conformance (#2018): the capability switch.
    derivationLimits: capabilityEnabled(opts, "derivation-limits"),
    // @spec mission-base#requesting, intent#record (#2095, D1415): the
    // record funnel refuses a Mission without an Intent unless the
    // configuration accepts a base-only Mission request.
    intent: acceptsBaseOnly(layers) ? "optional" : "required",
    // @spec commitments#conformance (#2095, D1415): the base-only
    // configuration implements no Commitments, so its records carry none.
    ...(implementsLayers(layers) ? {} : { commitments: false }),
    // @spec mission-base#lineage, mission-base#lifecycle,
    // mission-base#creation-paths (#2095, D1411): every creation path's
    // renewal form, from the registrations the provider serves and the
    // Mission Record policy, the same inputs as the request checks and the
    // advertisement.
    renewal: renewalResolver(clientRegistrations, opts.missionRecords),
    ...(opts.submissionEvidenceVerificationWork !== undefined
      ? { submissionEvidenceVerificationWork: opts.submissionEvidenceVerificationWork }
      : {}),
    // @spec request-provenance#verification (#939 slice 2a-2): this AS's own
    // evidence types, consulted before the process-wide registry.
    ...(requestProvenance ? { submissionEvidenceTypes } : {}),
    // @spec control-plane#deployment-declaration (D27) — in-memory by default;
    // the file-backed single-writer store is the declared opt-in.
    ...(opts.kernelStore?.file ? { store: { file: opts.kernelStore.file } } : {}),
    // @spec control-plane#rollback (#250 step 3): the recovery witness.
    ...(opts.kernelStore?.file && opts.kernelStore.witness
      ? { recoveryWitness: { file: opts.kernelStore.witness } }
      : {}),
    // @spec control-plane#tombstones — the deployment's declared retention
    // horizons, composed into the detailed tombstone horizon. Every input is a
    // number this deployment actually declares: the access-token lifetime is
    // the longest-lived artifact that can name a Mission, the creation and
    // discharge idempotency windows bound replay against a terminal record,
    // and the child-cascade horizon is zero because the cascade commits inside
    // the terminal transition's own transaction.
    tombstoneHorizons: {
      credential_artifact_lifetime_seconds: TOPOLOGY.ttls.accessTokenSeconds,
      idempotency_retry_seconds: Math.max(
        DEFAULT_CREATION_TOMBSTONE_TTL_S,
        dischargeEventRetentionSeconds,
        LIFECYCLE_NONCE_TTL_S,
      ),
      child_cascade_seconds: (opts.derivationPolicy ?? DERIVATION_POLICY).max_mission_lifetime_s ?? 0,
      // (#1560, D770) the deployment's declared audit retention, where it
      // declares one; absent, the kernel's default.
      ...(opts.auditRetentionSeconds !== undefined ? { audit_retention_seconds: opts.auditRetentionSeconds } : {}),
    },
    // @spec containment#containment-policy — the issuer-held ContainmentPolicy;
    // only containOnEvent reads it (the manual contain path is unaffected).
    containmentPolicy: CONTAINMENT_POLICY as never,
    // @spec discharge#discharge-authority — the issuer-held discharge-authority
    // policy. Absent as shipped: no deployment config declares a
    // `terminal_when` mapping, so the completion capability stays off and fails
    // closed until one does.
    ...(opts.dischargeAuthority ? { dischargeAuthority: opts.dischargeAuthority } : {}),
    dischargeEventRetentionSeconds,
    // @spec draft-mcguinness-oauth-mission#per-entry-enforcement — the AS-asserted
    // actor-type registry, config-shipped and optionally extended by the caller.
    actorProfiles: { ...ACTOR_PROFILES, ...(opts.actorProfiles ?? {}) },
    // @spec resource-access#delegate-eligibility: deny-all unless supplied.
    ...(opts.delegationPolicy ? { delegationPolicy: opts.delegationPolicy } : {}),
    // @spec child-delegation#fanout (#1304): deny-all unless supplied.
    ...(opts.childCreationPolicy ? { childCreationPolicy: opts.childCreationPolicy } : {}),
    ...(opts.activationPolicies ? { activationPolicies: opts.activationPolicies } : {}),
    ...(opts.governedPolicyApproval ? { governedPolicyApproval: opts.governedPolicyApproval } : {}),
    ...(opts.directApprovalRecording
      ? {
          directApprovalRecording: {
            rule: directApprovalRuleFrom({
              floor: approvalFloor,
              knownSubjects,
              approverApprovesFor,
              approverRoleSubs,
              catalog: opts.authoritySources ?? AUTHORITY_SOURCES,
            }),
          },
        }
      : {}),
    ...(opts.ceilingDrawdownRecording
      ? {
          ceilingDrawdownRecording: {
            rule: drawdownRecordingRuleFrom(opts.issuer, {
              recency: opts.ceilingDrawdownRecording.recency,
              activationPolicies: opts.activationPolicies ?? {},
              actionClasses: (progressive ?? noProgressiveForRecording()).actionClasses,
              knownSubjects,
              approverApprovesFor,
              approverRoleSubs,
              floorClassification: approvalFloor.classification,
              catalog: opts.authoritySources ?? AUTHORITY_SOURCES,
            }),
          },
        }
      : {}),
    ...(opts.resourceContracts ? { resourceContracts: opts.resourceContracts } : {}),
    // @spec mission#authority-sources, mission#approval-event — the deployment's
    // TRUSTED authority-source catalog (config/authority-sources.json plus the
    // governed policies it references). The approval event establishes
    // `authority_source` from this and from nothing a client sends.
    authoritySourceCatalog: (opts.authoritySources ?? AUTHORITY_SOURCES) as never,
    statusKey: statusKeys.privateKey,
    statusKid: statusKeys.kid,
    statusVerificationJwks: signing.asStatus.verification,
    ...(opts.now ? { now: opts.now } : {}),
    // Fan the committed transition out to the Status List republisher (PULL) and
    // any injected subscriber, e.g. the Mission Signals emitter (PUSH). The
    // continuation projection is not a subscriber: the kernel writes it in the
    // committing transaction (kernel.continuations), so a commit that is never
    // published still roots or terminates it.
    onLifecycleCommit: (commit) => {
      statusListPublisher?.markDirty();
      // @spec status#mission-lifecycle-endpoint ("Operations"): arm the timer
      // of a committed schedule, cancel it when its suspension ends.
      suspensionScheduler?.onLifecycleCommit(commit);
      opts.onLifecycleCommit?.(commit);
    },
  });
  // @spec request-provenance#replay (#939 slice 2a-2, D1119 Q5, #1963): the
  // type's replay store, by default on the kernel's database, so its pairs
  // and acceptance records are exactly as durable as the kernel. Registered
  // before anything else uses the kernel; a failure releases the kernel.
  let requestProvenanceStore: RequestProvenanceStore | undefined;
  if (requestProvenance) {
    try {
      requestProvenanceStore = requestProvenance.store ?? new SqliteRequestProvenanceStore(kernel.db);
      submissionEvidenceTypes.set(
        REQUEST_PROVENANCE_EVIDENCE_TYPE,
        createRequestProvenanceEvidenceType({
          trust: requestProvenance.config,
          store: requestProvenanceStore,
          acceptanceRetentionSeconds: requestProvenanceAcceptanceRetention(
            requestProvenance.config.clock_skew_seconds,
            opts.deferredApproval?.pendingLifetimeS,
          ),
          ...(opts.now ? { now: opts.now } : {}),
        }),
      );
    } catch (e) {
      kernel.close();
      throw e;
    }
  }
  // @spec id-continuation-assertion, control-plane#serialization (#250): the
  // continuation projection lives on the kernel's database and is written in
  // its committing transactions; the adapters reach it through this name.
  const continuationStore = kernel.continuations;
  // @spec runtime#input-authority-dependency (#830, D798): lifecycle-mediated
  // enforcement of the declared dependency, where the declaration declares it.
  const authorityReconciler =
    dependency?.declaration.enforcement.lifecycle === true
      ? new AuthorityReconciler({ kernel, declaration: dependency.declaration, resolver: dependency.resolver })
      : undefined;
  if (authorityReconciler && dependency?.reconcileIntervalMs !== undefined) {
    const timer = setInterval(() => void authorityReconciler.reconcile(), dependency.reconcileIntervalMs);
    timer.unref();
    dependencyTimers.push(timer);
  }
  if (schedulesAdopted) {
    suspensionScheduler = new SuspensionScheduler(kernel, {
      ...(opts.suspensionSchedules?.timers ? { timers: opts.suspensionSchedules.timers } : {}),
    });
  }
  // @spec status#mission-lifecycle-endpoint ("Operations"), control-plane#fanout:
  // a scheduled revocation also destroys the Mission's OAuth grant, as the
  // record endpoint's `DELETE` does, so refresh fails structurally. The
  // effect follows the COMMITTED terminal event that names the schedule it
  // applied, so it is owed whichever path committed the transition (a read, a
  // request, or the timer), and it is a durable delivery: a failed attempt
  // stays pending with its backoff and the next drain retries it. `capture`
  // snapshots the grant identifier inside the commit transaction; destroying
  // an already-destroyed grant finds nothing and succeeds, so a redelivery is
  // harmless. Registered whatever the deployment's schedule setting, so a
  // schedule committed before a restart that turned schedules off still owes
  // it.
  kernel.registerDurableSubscriber<{ grantId: string }>({
    id: "scheduled-termination-grant-destroy",
    capture: (commit) => {
      if (!TERMINAL_STATES.has(commit.state) || !commit.applied_schedule) return undefined;
      const grantId = kernel.get(commit.id)?.grant_id;
      return grantId ? { grantId } : undefined;
    },
    deliver: async ({ grantId }) => {
      const p = terminalProvider;
      // Retryable, never accepted-by-default: acknowledging while the provider
      // is unavailable would drop the destruction the transition owes.
      if (!p) throw new Error("provider is not constructed yet");
      const grant = await p.Grant.find(grantId);
      await grant?.destroy();
    },
  });
  // The publisher compares a cached token's own `exp` against the same clock
  // that signed it (@spec control-plane#fresh-observation).
  statusListPublisher = new StatusListPublisher(
    () => kernel.publishStatusList(),
    () => kernel.nowDate(),
  );
  // AROP DTR store, wired onto the real /token deferred grant (D42).
  const deferrals = new DeferralStore(kernel);
  // @spec expansion — the DTR deferred-completion store for Mission EXPANSION
  // (widening; distinct from AROP, which never widens).
  // @spec child-delegation#carryover — the deployment's carryover configuration
  // rides the same store: absent or disabled, no plan is prepared, no
  // identifier is reserved, and ordinary cascade remains the default.
  const expansionDeferrals = new ExpansionDeferralStore(
    kernel,
    () => kernel.nowDate(),
    opts.childMissionCarryover ?? CHILD_MISSION_CARRYOVER,
    opts.approvalFloor ?? APPROVAL_FLOOR,
    // @spec progressive#ceiling-reconsent (#1017): the re-consent offer.
    opts.progressive?.ceilingOffer,
  );
  const expansionRateLimit = opts.expansionRateLimit ?? DEFAULT_EXPANSION_RATE_LIMIT;
  const expansionRateLimiter = new ExpansionRateLimiter(
    expansionRateLimit.max,
    expansionRateLimit.windowSeconds,
    () => kernel.nowDate().getTime(),
  );
  // @spec expansion#creation-idempotency — the creation-idempotency store over
  // the kernel database (instances over the same kernel share the table; this
  // one is exposed for tests/exhibit to observe or perturb recorded operations).
  const creationIdempotency = new CreationIdempotencyStore(kernel);
  // @spec deferred-approval#deferred-approval: the Deferred Mission Approval
  // store, on the kernel database, only where the opt-in capability is on.
  // @spec authority-server#join-disclosure (#1591, D708): every enrollee
  // holds the PEP role, the PDP role, or both.
  if (opts.joinEnrollment) assertJoinEnrollment(opts.joinEnrollment);
  // @spec mission#intent-submission-evidence: the deployment-global required
  // evidence types, unioned with the client's registered ones, as the
  // synchronous decision applies them (requiredEvidenceTypesFor).
  const requiredEvidenceTypes = (clientId: string): string[] => {
    const required = new Set(opts.requiredIntentEvidenceTypes ?? []);
    const registration = clientRegistrations.find((c) => c.client_id === clientId);
    const perClient = registration?.required_intent_evidence_types;
    if (Array.isArray(perClient)) for (const t of perClient) if (typeof t === "string") required.add(t);
    return [...required];
  };
  const missionApprovalDeferrals = capabilityEnabled(opts, "deferred-approval")
    ? new MissionApprovalDeferralStore(kernel, {
        requiredEvidenceTypes,
        onPolicyRefusal: opts.deferredApproval?.onPolicyRefusal ?? "deny",
        ...(opts.deferredApproval?.pendingLifetimeS !== undefined
          ? { pendingLifetimeS: opts.deferredApproval.pendingLifetimeS }
          : {}),
        ...(opts.deferredApproval?.maxPendingPerClient !== undefined
          ? { maxPendingPerClient: opts.deferredApproval.maxPendingPerClient }
          : {}),
        ...(opts.deferredApproval?.modelAdvisor ? { modelAdvisor: opts.deferredApproval.modelAdvisor } : {}),
      })
    : undefined;

  // @spec id-continuation-assertion — continuation-grant defaults. The AS is its
  // OWN Continuation Assertion Issuer in the demo, trusted only under its
  // continuation-purpose as-continuation key, not every key on its jwks_uri
  // (D39 per-purpose), and only for its own hops: the roots it accepts as their
  // RAS (ICA -02 5.5.3 rule 3, 7.3). That key also signs the continuation
  // ID-JAG; the validator's pinned ICA typ keeps the two token types apart. The
  // resource->AS map mirrors the demo cross-domain wiring (stack.ts). The
  // subject resolver is deterministic over a constant salt.
  const publicJwks = {
    keys: [...tokenPublished, ...signing.asStatus.published, ...signing.asTxn.published, ...signing.asContinuation.published],
  };
  const continuationAssertionIssuers: ContinuationIssuer[] = opts.continuationAssertionIssuers ?? [
    { iss: opts.issuer, jwks: { keys: signing.asContinuation.verification } as never, attestsFor: [] },
  ];
  const resourceToAs =
    opts.resourceToAs ??
    ((r: string) => (r === TOPOLOGY.resources.saas ? TOPOLOGY.issuers.ras : opts.issuer));
  const subjectResolver = opts.subjectResolver ?? defaultSubjectResolver(opts.issuer);
  const continuationHopLimit = opts.continuationHopLimit ?? DEFAULT_CONTINUATION_HOP_LIMIT;
  if (!Number.isSafeInteger(continuationHopLimit) || continuationHopLimit < 1) {
    throw new Error("continuationHopLimit must be a finite positive integer (ICA -02 6.3)");
  }

  if (opts.approverLogin && !opts.approvalSessions) {
    throw new Error("the approver login records its logins in approvalSessions, which is not configured");
  }
  // One single-use `jti` cache for every client-assertion surface.
  const dpopProofReplay = opts.dpopProofReplay ?? newDpopProofReplay();
  // @spec authority-server#join-assertion (#1454): the MAS's Join Assertion
  // endpoint, its callers authenticated as at the Lifecycle endpoint, with the
  // assertion's `aud` the MAS issuer identifier as its sole value (D685, D690).
  const joinAssertionService = opts.joinAssertions
    ? new JoinAssertionService({
        issuer: opts.issuer,
        kernel,
        deployment: opts.joinAssertions,
        enrollment: (clientId) => enrolleeOf(opts.joinEnrollment, clientId),
        authenticate: (params, authorization) =>
          authenticateLifecycleClient(
            { issuer: opts.issuer, clients: clientRegistrations, replay: dpopProofReplay, now: () => kernel.nowDate() },
            params,
            authorization,
          ),
      })
    : undefined;
  const provider = buildProvider({
    issuer: opts.issuer,
    kernel,
    deferrals,
    expansionDeferrals,
    expansionRateLimiter,
    ...(missionApprovalDeferrals ? { missionApprovalDeferrals } : {}),
    creationIdempotency,
    statusListPublisher,
    clients: clientRegistrations,
    // @spec #831 (role binding): the provider signs with the access-token key
    // alone; every role's public key is still published on the jwks_uri
    // (`publicJwks`, served by the adapter). @spec #831 B2: it also verifies
    // its own JWTs (an `id_token_hint`) under the access-token role's overlap
    // generations, held verify-only and ahead of the signer, so `key_ops`
    // alone keeps them out of signing; no other role's key is held.
    jwks: {
      keys: [
        ...tokenVerification.filter((k) => k.kid !== tokenKid).map((k) => new VerifyOnlySigningKey(k)),
        tokenJwk,
      ] as never,
    },
    publicJwks,
    ...(ringState.revision !== undefined ? { jwksRevision: ringState.revision } : {}),
    ...(historicalKeySet !== undefined ? { historicalKeySet } : {}),
    accessTokenJwks: { keys: tokenVerification },
    allowHeadlessAdjudication: opts.allowHeadlessAdjudication ?? false,
    ...(opts.approvalSessions ? { approvalSessions: opts.approvalSessions } : {}),
    ...(opts.deviceVerificationThrottle ? { deviceVerificationThrottle: opts.deviceVerificationThrottle } : {}),
    ...(opts.approverLogin ? { approverLogin: new ApproverLoginRelyingParty(opts.approverLogin, opts.issuer) } : {}),
    approverApprovesFor,
    knownSubjects,
    ...(opts.requiredIntentEvidenceTypes
      ? { requiredIntentEvidenceTypes: opts.requiredIntentEvidenceTypes }
      : {}),
    approverRoleSubs,
    approvalFloor,
    accessTokenTTL: TOPOLOGY.ttls.accessTokenSeconds,
    // @spec mission#caller-authorization-and-minimization — the registered
    // RFC 7662 introspection principals (config/introspection.json).
    // @spec mission#optional-capabilities (#2018): the shipped registry is
    // inert where the Introspection capability is off, since no route serves
    // it; a principal the caller adds is a configured introspecting consumer,
    // which the provider refuses at construction while the capability is off.
    introspectionPrincipals: [
      ...(capabilityEnabled(opts, "introspection") ? INTROSPECTION_PRINCIPALS : []),
      ...(opts.testIntrospectionPrincipals ?? []),
    ],
    // @spec mission#designation (#869, D449): config/delegation.json.
    designableClients: opts.designableClients ?? DESIGNABLE_CLIENTS,
    // @spec mission#authority-proposal (#1531, D741): config/governed-resources.json.
    governedResources: opts.governedResources ?? GOVERNED_RESOURCES,
    ...(opts.missionRecords ? { missionRecords: opts.missionRecords } : {}),
    ...(opts.missionLayers ? { missionLayers: opts.missionLayers } : {}),
    ...(opts.bearerTokenExchange === true ? { bearerTokenExchange: true } : {}),
    ...(dependency ? { authorityDependencyDeclared: true } : {}),
    ...(opts.testClientCredentials === true ? { testClientCredentials: true } : {}),
    ...(opts.testDpopNonces === true ? { testDpopNonces: true } : {}),
    // @spec mission#delegation-constraints (#869): the issuance index, which
    // is also the delegation accounting, exposed on BuiltAs.
    tokenIssuanceStore,
    // @spec discharge#discharge-authority — service-token principals and their
    // scopes; merged over the default (the dev token holds both grants).
    ...(opts.serviceTokenPrincipals
      ? { serviceTokenPrincipals: opts.serviceTokenPrincipals }
      : {}),
    ...(opts.joinEnrollment ? { joinEnrollment: opts.joinEnrollment } : {}),
    ...(Object.keys(lifecycleClientGrants).length > 0 ? { lifecycleClientGrants } : {}),
    ...(opts.distinctResumeGrant ? { distinctResumeGrant: true } : {}),
    ...(schedulesAdopted ? { suspensionSchedules: true } : {}),
    ...(opts.crossOrg ? { crossOrg: opts.crossOrg } : {}),
    // @spec txn-authorization#challenge-redemption — the endpoint's
    // configuration, assembled from the caller's deployment inputs plus this
    // AS's own per-purpose transaction-token signing key (D39).
    ...(opts.transactionAuthorization
      ? {
          txnAuthorization: {
            ...opts.transactionAuthorization,
            tokenKey: txnKeys.privateKey,
            tokenKid: txnKeys.kid,
          },
        }
      : {}),
    // @spec child-delegation#child-client-identity — sign the child-bound RFC 7523
    // authorization grant with the AS token key (verifies on the jwks_uri).
    childGrantKey: tokenPrivateKey,
    childGrantKid: tokenKid,
    childGrantAlg: asToken.alg,
    // @spec authority-server#mission-join (#557) — the dev-only ordinary
    // issuance route, signed with this AS's own token key so the resource
    // verifies it on the jwks_uri exactly as it verifies a Mission-bound one.
    // @spec mission#authority-proposal (#1531, D741): its audience is the join
    // route's own resource (config/mas-join.json `join_resource`), which is not
    // Mission-governed; the payments resource is, so the route never mints
    // for it.
    ...(opts.devOrdinaryIssuance
      ? {
          devOrdinaryIssuance: {
            key: tokenPrivateKey,
            kid: tokenKid,
            alg: asToken.alg,
            audience: MAS_JOIN.join_resource,
          },
        }
      : {}),
    // @spec id-continuation-assertion — the RFC 8693 token-exchange continuation
    // grant. The continuation ID-JAG is an identity grant, so it is signed with
    // its OWN dedicated ES256 as-continuation key (D39 per-purpose). That key is
    // published on the AS jwks_uri (so the ID-JAG verifies there) AND trusted by
    // the RAS (so it redeems). ES256 matches the header issueCrossDomainGrant
    // hardcodes; the RS256 AS token key could not have signed it.
    continuationStore,
    continuationAssertionIssuers,
    crossDomainClients: opts.crossDomainClients ?? TOPOLOGY.crossDomainClients,
    continuationReplay: newReplayCache(),
    continuationHopLimit,
    resourceToAs,
    subjectResolver,
    continuationGrantKey: continuationKeys.privateKey,
    continuationGrantKid: continuationKeys.kid,
    templateStore,
    dispatchPolicies,
    actionApprovalPolicy: opts.actionApprovalPolicy ?? ACTION_APPROVAL_POLICY,
    ...(opts.budgetExposure ? { budgetExposure: opts.budgetExposure } : {}),
    ...(opts.enforcementScopeStatement !== undefined ? { enforcementScopeStatement: opts.enforcementScopeStatement } : {}),
    protectedEventSources,
    issuerEvidence,
    // @spec issuance-grant#effective-set-projection (#617 review 1) — the
    // Effective Authority Set resolution seam. Omitted means the local kernel
    // is the source (it is the authoritative record in this deployment); a
    // consuming AS whose source is a remote MAS Mission Status client injects
    // one that raises SourceUnavailableError for the transient class.
    ...(opts.authoritySource ? { authoritySource: opts.authoritySource } : {}),
    ...(opts.stateRecoveryRetryAfter !== undefined
      ? { stateRecoveryRetryAfter: opts.stateRecoveryRetryAfter }
      : {}),
    dpopProofReplay,
    ...(opts.missionStatusRateLimit ? { missionStatusRateLimit: opts.missionStatusRateLimit } : {}),
    ...(joinAssertionService ? { joinAssertionService } : {}),
    // @spec mission#scope-projection — the trusted out-of-band mapping.
    scopeProjection: opts.scopeProjection ?? SCOPE_PROJECTION,
    transformationCapabilities,
    processBootId,
    ...(opts.capabilities ? { capabilities: opts.capabilities } : {}),
    ...(progressive ? { progressive } : {}),
    // @spec mission-base#approval (#2095): a kernel store read from the
    // environment carries the deployment's cookie keys (kernelStoreFromEnv).
    ...(opts.cookieKeys ? { cookieKeys: opts.cookieKeys } : opts.kernelStore?.cookieKeys ? { cookieKeys: opts.kernelStore.cookieKeys } : {}),
  });
  // Publish the provider to the scheduled-termination subscriber now that
  // construction is complete (no lifecycle commit could have fired earlier).
  terminalProvider = provider;
  // @spec control-plane#fanout, control-plane#tombstones — startup recovery,
  // run AFTER the provider exists so a pending durable delivery can actually
  // be attempted. It marks pending deliveries owed to subscribers that are no
  // longer registered, replays committed-but-unpublished transitions from the
  // durable outbox, awaits runnable deliveries, and prunes settled outbox rows
  // and expired tombstone detail past the composed retention horizon. A no-op
  // on the in-memory default; the `store.file` opt-in is what makes it
  // observable across a restart.
  await kernel.recoverAtBoot();
  // @spec child-delegation#request-processing step 4 (#1326): revoke any child
  // that a client other than its parent's own created before the step-4 check
  // existed, while its creation operation is retained.
  // @spec expansion#verification-order step 4 (#1349, D516): revoke any
  // successor created through another client's committed deferral, as its
  // retained deferral identifies it.
  // @spec expansion#verification-order step 4 (#1372, D528): revoke any
  // ceiling-drawdown successor another client requested, as its recorded
  // `activation_actor` identifies it. Then attempt the durable effects
  // (the durable subscribers' deliveries) of every transition the sweeps committed before serving a
  // request: unconditionally, since the expiry clock each sweep runs first
  // can commit an `expired` transition that no revocation count reports. A
  // failed revocation throws, so the assembly is not served.
  const revokedChildren = revokeChildrenCreatedByAnotherClient(kernel, creationIdempotency);
  const successorRemediation = revokeSuccessorsExpandedByAnotherClient(kernel, expansionDeferrals);
  const drawdownRemediation = revokeDrawdownSuccessorsRequestedByAnotherClient(kernel);
  await kernel.drainLifecycleOutbox();
  // @spec status#mission-lifecycle-endpoint ("Operations"): re-arm every
  // persisted schedule, delivering any whose deadline passed while the
  // process was down, before this assembly serves a request.
  await suspensionScheduler?.recover();
  // @spec mission-base#approval (#2095): the scheduled sweep of expired kernel
  // state, armed once the assembly is ready to serve and stopped when its
  // kernel closes.
  kernel.scheduleSweep(opts.expirySweep?.intervalMs ?? DEFAULT_SWEEP_INTERVAL_MS, opts.expirySweep?.timers);

  return {
    provider,
    kernel,
    deferrals,
    expansionDeferrals,
    expansionRateLimiter,
    ...(missionApprovalDeferrals ? { missionApprovalDeferrals } : {}),
    ...(requestProvenanceStore ? { requestProvenanceStore } : {}),
    creationIdempotency,
    issuer: opts.issuer,
    signingKeyMode: "ring" in keySource ? "ring" : "ephemeral",
    renewalNoneReachable: renewalNoneReachable(clientRegistrations, opts.missionRecords),
    agentClientJwk: agent.privateJwk,
    cancelDeviceSession: (userCode: string, description?: string) => cancelDeviceSession(provider, userCode, description),
    childClientJwk: child.privateJwk,
    governedClientJwk: governed.privateJwk,
    ledgerReconcilerClientJwk: ledgerReconciler.privateJwk,
    canonicalResource: CANONICAL_RESOURCE,
    continuationStore,
    tokenIssuanceStore,
    templateStore,
    issuerEvidence,
    protectedEventSources: seededSources,
    devOrdinaryIssuance: opts.devOrdinaryIssuance === true,
    ...(opts.capabilities ? { capabilities: opts.capabilities } : {}),
    // The provider receives the record policy, the transaction authorization
    // configuration, the dev ordinary-token key and the cross-organization
    // configuration exactly where these options are set (buildProvider above).
    servedCapabilities: servedCapabilities({
      capabilities: opts.capabilities,
      ...(opts.missionRecords ? { missionRecords: opts.missionRecords } : {}),
      ...(opts.transactionAuthorization ? { txnAuthorization: opts.transactionAuthorization } : {}),
      ...(opts.devOrdinaryIssuance ? { devOrdinaryIssuance: true } : {}),
      ...(opts.crossOrg ? { crossOrg: opts.crossOrg } : {}),
    }),
    ...(suspensionScheduler ? { suspensionScheduler } : {}),
    ...(joinAssertionService ? { joinAssertions: joinAssertionService } : {}),
    ...(authorityReconciler ? { authorityReconciler } : {}),
    ...(dependency ? { stopAuthorityDependency: () => dependencyTimers.forEach((timer) => clearInterval(timer)) } : {}),
    ...(dependency
      ? {
          authorityDependency: {
            declaration: dependency.declaration,
            resolver: dependency.resolver,
            ...(dependency.evidence ? { evidence: dependency.evidence } : {}),
            ...(dependency.now ? { now: dependency.now } : {}),
            ...(authorityReconciler ? { reconciliation: () => authorityReconciler.lag() } : {}),
            // The principal and client a Mission's dependency is evaluated for,
            // from this kernel's record: only a Mission this AS holds, under an
            // authority source the declaration governs.
            governed: (mission: { id: string; issuer: string }) => {
              const record = kernel.get(mission.id);
              if (!record || record.issuer !== mission.issuer) return undefined;
              if (!(dependency.declaration.governs.authority_sources as readonly string[]).includes(record.authority_source.type)) {
                return undefined;
              }
              return { subject: record.subject, clientId: record.client_id };
            },
          } satisfies AuthorityDependencyEnforcement,
        }
      : {}),
    startupRemediation: {
      revokedChildren,
      successors: successorRemediation,
      drawdownSuccessors: drawdownRemediation,
    },
  };
}

/**
 * #1326, #1349, #1372: the operator notices a launcher logs for a build's
 * startup remediation (what it revoked from a kernel written before #1340,
 * the committed expansions from another client it could not resolve, and the
 * drawdown successors whose provenance it could not confirm); none when it
 * did nothing.
 */
export function startupRemediationNotices(
  remediation: BuiltAs["startupRemediation"],
): Array<{ level: "info" | "warn"; message: string; detail: Record<string, unknown> }> {
  const { revokedChildren, successors, drawdownSuccessors } = remediation;
  return [
    ...(revokedChildren.length + successors.revoked.length + drawdownSuccessors.revoked.length > 0
      ? [{
          level: "info" as const,
          message: "revoked Missions another client created before #1340",
          detail: {
            revokedChildren,
            revokedSuccessors: successors.revoked,
            revokedDrawdownSuccessors: drawdownSuccessors.revoked,
          },
        }]
      : []),
    ...(successors.unresolved.length > 0
      ? [{
          level: "warn" as const,
          message: "committed expansions from another client whose successor could not be identified",
          detail: { unresolved: successors.unresolved },
        }]
      : []),
    ...(drawdownSuccessors.unresolved.length > 0
      ? [{
          level: "warn" as const,
          message: "ceiling-drawdown successors from another client whose provenance could not be confirmed",
          detail: { unresolved: drawdownSuccessors.unresolved },
        }]
      : []),
  ];
}
export {
  DEFAULT_MISSION_STATUS_RATE_LIMIT,
  type MissionStatusRateLimit,
  MissionStatusRateLimiter,
} from "./adapters/status-rate-limit.js";
