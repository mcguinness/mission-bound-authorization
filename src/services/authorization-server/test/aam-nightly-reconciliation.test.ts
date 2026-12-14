/**
 * Cloudflare's Agent Access Model "Nightly Reconciliation", expressed ENTIRELY
 * in Mission vocabulary and driven end-to-end against the LIVE stack: the real
 * AS over HTTP, the OpenFGA-backed PDP, the real payments PEP, the real egress
 * gate, and the real console-bff activity-log join. Each `it()` is one AAM step;
 * the AAM -> Mission mapping is narrated in the names and comments. See notes/AAM.md.
 *
 * AAM component            -> Mission realization exercised here
 *   Task Template + ceiling ->  oauth-mission-template + POST /templates
 *   Agent Identity Broker   ->  the mission-dispatch grant (low-consequence), its
 *                                Dispatch Handoff to the selected Agent, and
 *                                an ordinary human approval (external-commitment)
 *   Task-Scoped Access Eng. ->  the PDP (@mission/pdp evaluate over OpenFGA)
 *   Mediation Layer         ->  the payments PEP + the harness EgressGate
 *   Trust Ratchet           ->  Mission Containment (protected-event ingestion)
 *   Agent Activity Log      ->  ConsoleBff.activityLog() (the console-bff join)
 *
 * @spec draft-mcguinness-oauth-mission-template#prohibited-classes: the
 * Template draft forbids a Dispatch from ever conferring a prohibited class
 * (external-commitment among them), even when that class sits inside the
 * Template Ceiling. Bob's consent ceiling below still names
 * payments:remittance.send (the nightly job's whole scope, consented once),
 * but every dispatch attempt that would grant it is refused
 * dispatch_prohibited_class: the Template only ever instantiates the
 * low-consequence read and reconcile slice at machine speed. The actual
 * remittance runs under a SEPARATE, ordinarily-approved Mission (a `direct`
 * approval_basis) that a human approved, never under a dispatched instance.
 * Containment (the Trust Ratchet) applies to whichever Mission actually
 * holds the capability, not only to a dispatched instance (step 6).
 *
 * Auto-skips only when OpenFGA is unreachable (docker compose up); with the
 * gate up this file runs all eight steps (0 skipped).
 */

import { randomUUID } from "node:crypto";
import { type Server } from "node:http";
import {
  AAM_RECONCILIATION_LIFETIME_S,
  aamReconciliationTemplate,
  CANONICAL_RESOURCE,
  DEV_SERVICE_TOKEN,
  type SeededTrustedSource,
} from "@mission/demo-data";
import {
  createEphemeralEvidenceKeys,
  EvidenceStore,
  PaymentsStore,
  Pep,
  type TokenFacts,
  credentialAuthorityFrom
} from "@mission/mcp-payments";
import {
  evaluate as evaluateRequest,
  type EvaluationRequest,
  Fga,
  type MissionView,
  relationForAction,
  stalenessBound,
} from "@mission/pdp";
import {
  calculateJwkThumbprint,
  type CryptoKey,
  decodeJwt,
  exportJWK,
  generateKeyPair,
  importJWK,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { EgressGate, type EgressRefusal } from "../../agent/src/egress-gate.js";
import { buildScopeStatement, scopeDigest } from "../../agent/src/harness-scope.js";
import { ConsoleBff } from "../../console-bff/src/index.js";
import { CHILD_JWT_BEARER_GRANT_TYPE } from "../src/adapters/child-grant.js";
import {
  ACCESS_TOKEN_TOKEN_TYPE,
  JWT_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from "../src/adapters/continuation-grant.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { type AuthorityEntry, type BuiltAs, buildAuthorizationServer } from "../src/index.js";
import { capabilityPresentationFor } from "./capability-presentation.helper.js";
import { openScenarioClaims, pepDecisionInputs } from "./pep-decision-inputs.helper.js";
import { EVALUATION_CONTEXT_UNCLAIMED_FIXTURE, RESOURCE_POLICY_PERMITS_ALL_FIXTURE, withMissionContractReference } from "@mission/pdp/test-support";
import { withCredential } from "../../pdp/test/with-credential.js";
import { FAR_EXPIRES_AT } from "./relative-expiry.helper.js";

/** #1994: the claim domain this scenario's high-consequence permits are claimed in. */
const SCENARIO_CLAIMS = openScenarioClaims(() => new Date());

// Every decision carries the credential's own authority (#825 PR 2b); the
// fixture adds a neutral one where a test does not name it, with the contract
// reference the Mission's entry carries (#249, D865).
const evaluate = (req: EvaluationRequest, opts: Parameters<typeof evaluateRequest>[1]) =>
  evaluateRequest(withCredential(withMissionContractReference(req, opts.view)), opts);

/** @spec runtime#idempotency (#917): one fresh `idempotency_key` per intended execution. */
const idem = (): string => `idem_${randomUUID()}`;

// @spec runtime-evidence#decision-evidence-object (#741): one bundle per
// test module. `signing`/`resolver` wire the PEP's store; `decide` is the
// decision point's entry point, which closes over the PDP's emission path.
const EVIDENCE_KEYS = createEphemeralEvidenceKeys({ resourcePolicy: RESOURCE_POLICY_PERMITS_ALL_FIXTURE });

const PORT = 14501;
const ISSUER = `http://localhost:${PORT}`;
const RESOURCE = CANONICAL_RESOURCE;
const FAR_FUTURE = FAR_EXPIRES_AT;
// The consent ceiling's bounded lifetime (the AAM "bounded task budget"). Well
// below FAR_FUTURE, so the clamp is observable but never expires mid-run.
const LIFETIME_S = AAM_RECONCILIATION_LIFETIME_S;
const ANTHROPIC = "https://api.anthropic.com";
const TAINT_EVENT_ID = "aam-taint-1";

const API_URL = process.env.OPENFGA_HTTP_URL ?? "https://localhost:8080";
const KEY = process.env.OPENFGA_PRESHARED_KEY ?? "dev-preshared-key-change-me";
const CA = process.env.OPENFGA_CA_CERT;

async function reachable(): Promise<boolean> {
  try {
    if (CA) process.env.NODE_EXTRA_CA_CERTS = CA;
    const res = await fetch(`${API_URL}/healthz`, { headers: { authorization: `Bearer ${KEY}` } });
    return res.ok;
  } catch {
    return false;
  }
}

const up = await reachable();
const d = up ? describe : describe.skip;
if (!up) console.warn("OpenFGA unreachable; skipping AAM nightly-reconciliation e2e (docker compose up)");

type DpopKeys = { privateKey: CryptoKey; publicKey: CryptoKey };

let as: BuiltAs;
let asServer: Server;
let fga: Fga;
let modelId: string;
let clientKey: CryptoKey; // the dispatcher (ap-agent) private_key_jwt key
let dpopKeys: DpopKeys; // the dispatcher's DPoP key (binds the dispatched token)
let dispatcherJkt: string;
// The instance's selected Agent (subagent-invoice-extractor, its recorded
// client_id): its own client key and DPoP key, after the Dispatch Handoff.
let agentClientKey: CryptoKey;
let agentDpopKeys: DpopKeys;
let agentJkt: string;
let payments: PaymentsStore;
let pep: Pep;
let pepEvidence: EvidenceStore;
let egressEvidence: EvidenceStore;
const egressRefusals: EgressRefusal[] = [];
let seq = 0;

// The harness egress scope statement: inference_api is mediated to a single
// destination; transport in_memory forces containment_claim: "none" (the honest
// downgrade; see notes/AAM.md). The gate itself is built in step 4, once the
// dispatched Mission id exists.
const SCOPE_STATEMENT = buildScopeStatement({
  isolation_mechanism: "in-process AAM reference demo (no isolation boundary)",
  transport: "in_memory",
  mediated_action_classes: ["payments"],
  excluded_unmediated_paths: ["direct process network access"],
  channel_classes: [{ channel_class: "inference_api", disposition: "mediated", destinations: [ANTHROPIC] }],
});

// State threaded across the eight sequential steps.
let templateId = "";
let templateHash = "";
let dispatchedMissionId = ""; // low-consequence, machine-speed (Template-dispatched)
let dispatchedAccessToken = "";
let agentAccessToken = ""; // the selected Agent's own token, redeemed from the handoff
let familyRefreshToken = "";
let humanMissionId = ""; // the external-commitment capability, human-approved
let restoredHumanMissionId = "";

// --- Auth helpers (ap-agent = the scheduler/dispatcher client) ---------------

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);
}

async function agentClientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "subagent-invoice-extractor-auth" })
    .setIssuer("subagent-invoice-extractor")
    .setSubject("subagent-invoice-extractor")
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentClientKey);
}

async function dpopProof(
  htu: string,
  htm: string,
  extra: Record<string, unknown> = {},
  keys: DpopKeys = dpopKeys,
): Promise<string> {
  return new SignJWT({ htu, htm, ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

/**
 * POST /token with private_key_jwt + DPoP and the mandatory dpop-nonce retry,
 * as the dispatcher (the default) or as the selected Agent with its own keys.
 */
async function tokenRequest(params: Record<string, string>, party: "dispatcher" | "agent" = "dispatcher"): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const keys = party === "agent" ? agentDpopKeys : dpopKeys;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(htu, "POST", extra, keys) },
      body: new URLSearchParams({
        ...params,
        client_assertion: party === "agent" ? await agentClientAssertion() : await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

async function createTemplateAdmin(body: unknown): Promise<Response> {
  return fetch(`${ISSUER}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify(body),
  });
}

async function dispatch(params: {
  intent: string;
  dispatchEventId: string;
  authorizationDetails?: string;
}): Promise<Response> {
  return tokenRequest({
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id: templateId,
    mission_intent: params.intent,
    dispatch_event_id: params.dispatchEventId,
    ...(params.authorizationDetails ? { authorization_details: params.authorizationDetails } : {}),
  });
}

/**
 * @spec mission-template#dispatch-handoff: the dispatcher exchanges the
 * dispatched token (bound to its own key) for a single-use grant naming the
 * instance's selected Agent.
 */
async function handoff(dispatchedToken: string): Promise<Response> {
  return tokenRequest({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: dispatchedToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    mission_dispatch_handoff: "true",
  });
}

/** The selected Agent redeems the handoff grant (RFC 7523) for its own token. */
async function redeemHandoff(grant: string): Promise<Response> {
  return tokenRequest({ grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant }, "agent");
}

/** The RFC 8693 request_refresh_token exchange, as the selected Agent: its own
 *  access token in, a rotated, sender-constrained refresh-token FAMILY out. */
async function asyncDelegate(agentToken: string): Promise<Response> {
  return tokenRequest(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      request_refresh_token: "true",
      subject_token: agentToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      creation_request_id: crypto.randomUUID(),
    },
    "agent",
  );
}

/**
 * The narrowing exchange (@spec mission-base#exchange, #2095), as the selected
 * Agent: its own access token in, one access token for RESOURCE out.
 */
async function narrow(agentToken: string): Promise<Response> {
  return tokenRequest(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: agentToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
    },
    "agent",
  );
}

/** A disconnected refresh, as the Agent: native grant_type=refresh_token against the family. */
async function refreshFamily(refreshToken: string): Promise<Response> {
  return tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken }, "agent");
}

/**
 * Mint an ORDINARY, human-approved Mission directly at the kernel (the
 * `direct` approval_basis path {@link ApproveInput}): approver bob, subject
 * alice (write-bearing missions need a distinct approver, per Governance D37),
 * never a Dispatcher, never a Template. This is the "human path" the
 * prohibited-class rule requires for payments:remittance.send.
 */
function approveHumanMission(intentJson: string, proposedAuthority?: AuthorityEntry[]): { id: string } {
  // The SAME wire string the Dispatch submitted (the Submission envelope) is
  // reused unmodified: parse it as the envelope and approve its semantic intent.
  const intent = as.kernel.validateSubmission(intentJson).intent;
  const record = as.kernel.approve({
    intent,
    ...(proposedAuthority ? { proposedAuthority } : {}),
    subject: { iss: ISSUER, sub: "alice" },
    approver: { iss: ISSUER, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `aam-human-evt-${seq++}`,
  });
  return { id: record.id };
}

// --- The consent ceiling + intents ------------------------------------------

/** The Task Template body, from the shared @mission/demo-data builder the
 *  terminal exhibit also uses, so the two cannot drift. */
function reconciliationTemplateBody(): Record<string, unknown> {
  return aamReconciliationTemplate(ISSUER, `aam-tmpl-evt-${seq++}`) as unknown as Record<string, unknown>;
}

/**
 * The LOW-CONSEQUENCE dispatch intent: read only. This is the only intent a
 * machine-speed Dispatch of this Template ever successfully instantiates.
 */
function lowConsequenceProposal(): AuthorityEntry[] {
  return [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.read"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];
}

function lowConsequenceIntent(): string {
  return JSON.stringify({
    intent: {
      goal: "nightly reconciliation of Acme invoices (read-only)",
      target_resources: [RESOURCE],
      expires_at: FAR_FUTURE,
    },
  });
}

/**
 * The PROHIBITED-CLASS intent: read invoices + post the finance remittance.
 * `payments:remittance.send` is within the Template Ceiling, but a Dispatch of
 * this intent MUST be refused dispatch_prohibited_class (external_commitment).
 * The same JSON string is reused, unmodified, as the mission_intent of the
 * ordinary human approval below: one intent, two paths, one of which the
 * Template refuses and one of which a human approves.
 */
function reconciliationProposal(): AuthorityEntry[] {
  return [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.read", "payments:remittance.send"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];
}

function reconciliationIntent(): string {
  return JSON.stringify({
    intent: {
      goal: "nightly reconciliation of Acme invoices",
      target_resources: [RESOURCE],
      expires_at: FAR_FUTURE,
    },
  });
}

/** An intent that exceeds the read/post ceiling (payment.schedule is in POLICY
 *  but was filtered out of this template's ceiling). */
function overCeilingProposal(): AuthorityEntry[] {
  return [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:payment.schedule"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];
}

function overCeilingIntent(): string {
  return JSON.stringify({
    intent: {
      goal: "schedule a payment (exceeds the reconciliation ceiling)",
      target_resources: [RESOURCE],
      expires_at: FAR_FUTURE,
    },
  });
}

// --- PDP + PEP helpers -------------------------------------------------------

/** The PDP's view of a Mission (kernel record -> MissionView incl. the containment delta). */
function viewFor(missionId: string): MissionView {
  const r = as.kernel.get(missionId);
  if (!r) throw new Error(`mission ${missionId} missing`);
  const fresh = as.kernel.applyExpiry(r);
  return {
    id: fresh.id,
    issuer: fresh.issuer,
    state: fresh.state,
    version: fresh.version,
    authority_hash: fresh.authority_hash,
    authority_set: fresh.authority_set,
    subject: fresh.subject,
    client_id: fresh.client_id,
    ...(fresh.containment
      ? { containment: { version: fresh.containment.containment_version, contained: fresh.containment.contained } }
      : {}),
  };
}

// @spec runtime#state-freshness: a synchronous live read, freshness-stamped
// at this read (Finding 1), supplied under the published `pep` placement.
// Implements the canonical (issuer, id) tuple contract (@spec
// authority-server#reference-tuple, #685 review): a same-id record under a
// different issuer is a miss, not a match.
const loadView = (ref: { id: string; issuer: string }) => {
  const r = as.kernel.get(ref.id);
  if (!r || r.issuer !== ref.issuer) return undefined;
  const view = viewFor(ref.id);
  return { view, observation: { state: view.state, version: view.version, mode: "fresh", freshness_at: new Date().toISOString() } };
};

/** A raw PDP decision for one Mission action (the Task-Scoped Access Engine). */

const evalAction = async (missionId: string, action: string) => {
  const view = viewFor(missionId);
  const inputs = pepDecisionInputs(action, view.state, new Date());
  return evaluate(
    {
      subject: { id: as.kernel.get(missionId)?.subject.sub ?? "unknown" },
      resource: { type: "invoice", id: "inv-1", properties: { audience: RESOURCE, operation_target: RESOURCE, vendor_id: "acme" } },
      action: { name: action, ...(inputs.actionProperties ? { properties: inputs.actionProperties } : {}) },
      context: {
        ...capabilityPresentationFor(action),
        // #1994: the class the payments PEP assigns, with what that class's
        // gates require (a fresh observation; a digest and key where high).
        ...inputs.context,
        mission: { id: view.id, issuer: view.issuer, authority_hash: view.authority_hash },
        // The reconciliation ceiling/proposal entries bind a max_amount across
        // invoice.read and remittance.send alike (@spec runtime#input-parameters:
        // presence-based, not action-based), so this raw PDP call needs the
        // same input the real Pep below already supplies from inv-1's actual
        // amount (125.00 USD, seeded in beforeAll).
        amount: { amount: "125.00", currency: "USD" },
      },
    },
    {
      view,
      fga,
      modelId,
      now: () => new Date(),
      stalenessBound,
      relationForAction,
      resourcePolicy: RESOURCE_POLICY_PERMITS_ALL_FIXTURE,
      // #773: this direct PDP call stands for a deployment that does not claim
      // Evaluation-Context Binding; the claimed path has its own witnesses.
      evaluationContextBinding: EVALUATION_CONTEXT_UNCLAIMED_FIXTURE,
      stateSourcePlacement: "pep",
      claims: SCENARIO_CLAIMS,
    },
  );
};

/** TokenFacts the PEP enforces from (token validation is upstream of the PEP). */
function tokenFactsFor(missionId: string): TokenFacts {
  const r = as.kernel.get(missionId);
  if (!r) throw new Error(`mission ${missionId} missing`);
  return {
    sub: r.subject.sub,
    clientId: "subagent-invoice-extractor",
    clientInstanceId: "aam-reconciler-inst",
    mission: { id: r.id, issuer: r.issuer, authority_hash: r.authority_hash },
    // The Agent's own key: it acts on the token it redeemed from the handoff.
    cnfJkt: agentJkt,
    // @spec runtime#input-authority (#825) — as issued for this Mission.
    credentialAuthority: credentialAuthorityFrom(r.authority_set),
  };
}

d("AAM Nightly Reconciliation, realized on Missions", () => {
  beforeAll(async () => {
    as = await buildAuthorizationServer({ issuer: ISSUER, allowHeadlessAdjudication: true });
    asServer = as.provider.listen(PORT);
    clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
    dpopKeys = await generateKeyPair("ES256", { extractable: true });
    dispatcherJkt = await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey));
    agentClientKey = (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey;
    agentDpopKeys = await generateKeyPair("ES256", { extractable: true });
    agentJkt = await calculateJwkThumbprint(await exportJWK(agentDpopKeys.publicKey));

    const conn = await Fga.bootstrap({ apiUrl: API_URL, presharedKey: KEY, caCertPath: CA });
    fga = conn.fga;
    modelId = conn.modelId;

    // The authoritative payments store the PEP reads effective params from.
    payments = new PaymentsStore();
    payments.seed(
      [{ id: "acme", name: "Acme", status: "approved" }],
      [{ id: "inv-1", vendor_id: "acme", amount: "125.00", currency: "USD", payee_account: "acct-acme", status: "payable" }],
    );
    pepEvidence = new EvidenceStore(EVIDENCE_KEYS.signing, EVIDENCE_KEYS.resolver);
    pep = new Pep({
      decide: EVIDENCE_KEYS.decide,
      payments,
      evidence: pepEvidence,
      fga,
      modelId,
      loadView,
      instanceEpoch: "aam-epoch",
    });

    // The gate's own evidence store; the gate is built in step 4 (needs the mission id).
    egressEvidence = new EvidenceStore();
  });

  afterAll(() => {
    asServer?.close();
  });

  // STEP 1: Consent once. AAM Task Template + capability ceiling.
  it("step 1 (consent once): POST /templates records the reconciliation ceiling + human approver", async () => {
    const res = await createTemplateAdmin(reconciliationTemplateBody());
    const body = (await res.json()) as { template_id?: string; template_version?: string; template_hash?: string };
    expect(res.status, JSON.stringify(body)).toBe(201);
    expect(body.template_id).toMatch(/^tmpl_/);
    expect(body.template_version).toBeTruthy();
    expect(body.template_hash).toMatch(/^sha-256:/);
    templateId = body.template_id as string;
    templateHash = body.template_hash as string;

    // The human approver of record is recorded on the Template (consent once).
    const stored = as.templateStore.get(templateId);
    expect(stored?.approver.sub).toBe("bob");
    // The ceiling carries the external-comms capability, consented to once for
    // the WHOLE nightly job, but consent to the ceiling is not consent for a
    // Dispatch to ever confer it (step 2 refuses every attempt).
    const ceilingActions = (stored?.ceiling ?? []).flatMap((e) => e.actions);
    expect(ceilingActions).toContain("payments:invoice.read");
    expect(ceilingActions).toContain("payments:remittance.send");
    expect(ceilingActions).not.toContain("payments:payment.schedule");
  });

  // STEP 2: Machine-speed dispatch, kept low-consequence. AAM Agent Identity Broker.
  it("step 2 (machine-speed dispatch): only the low-consequence read intent is admitted; remittance and over-ceiling are both refused", async () => {
    const res = await dispatch({
      intent: lowConsequenceIntent(),
      dispatchEventId: `evt-dispatch-${seq++}`,
      authorizationDetails: JSON.stringify(lowConsequenceProposal()),
    });
    const body = (await res.json()) as {
      access_token?: string;
      token_type?: string;
      mission_id?: string;
      authorization_details?: unknown;
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.token_type).toBe("DPoP");
    expect(body.mission_id).toBeTruthy();
    dispatchedMissionId = body.mission_id as string;
    dispatchedAccessToken = body.access_token as string;

    const record = as.kernel.get(dispatchedMissionId);
    expect(record).toBeDefined();
    // Template lineage + approver-of-record == the template's human.
    expect(record?.template?.template_hash).toBe(templateHash);
    expect(record?.approval_basis.consent_principal.sub).toBe("bob");
    // Authority Set == the template-clipped effective set (the dispatch response),
    // and it is READ-ONLY: the Dispatch never confers the prohibited class.
    expect(body.authorization_details).toEqual(as.kernel.effectiveAuthoritySet(record!));
    const actions = (body.authorization_details as Array<{ actions: string[] }>).flatMap((e) => e.actions);
    expect(actions).toContain("payments:invoice.read");
    expect(actions).not.toContain("payments:remittance.send");

    // @spec mission-template#prohibited-classes: the CONFORMANCE proof, an
    // intent that IS within the Template Ceiling (remittance.send is a
    // consented ceiling entry) is still refused, because it is a prohibited
    // class. This is what closes the finding: config now covers the class the
    // PEP classifies external_commitment, so no Dispatch can grant it.
    const prohibited = await dispatch({
      intent: reconciliationIntent(),
      dispatchEventId: `evt-prohibited-${seq++}`,
      authorizationDetails: JSON.stringify(reconciliationProposal()),
    });
    const prohibitedBody = (await prohibited.json()) as { mission_denial_reason?: string };
    expect(prohibited.status, JSON.stringify(prohibitedBody)).toBe(400);
    expect(prohibitedBody.mission_denial_reason).toBe("dispatch_prohibited_class");

    // A dispatch exceeding the ceiling is refused out_of_template_ceiling (a
    // DIFFERENT reason, distinguishing "not consented" from "consented but
    // too consequential for machine-speed dispatch").
    const refused = await dispatch({
      intent: overCeilingIntent(),
      dispatchEventId: `evt-over-${seq++}`,
      authorizationDetails: JSON.stringify(overCeilingProposal()),
    });
    const refusedBody = (await refused.json()) as { mission_denial_reason?: string };
    expect(refused.status, JSON.stringify(refusedBody)).toBe(400);
    expect(refusedBody.mission_denial_reason).toBe("out_of_template_ceiling");
  });

  // STEP 3: Disconnected run. AAM Agent Identity Broker (the Dispatch Handoff,
  // then the async-delegation transport).
  it("step 3 (disconnected run): the dispatcher hands the instance to its Agent, which obtains a refresh-token family clamped to its expiry", async () => {
    const record = as.kernel.get(dispatchedMissionId);
    // The Mission's absolute lifetime is bounded by the template (well below FAR_FUTURE).
    const missionExp = Math.floor(Date.parse(record?.expires_at as string) / 1000);
    expect(Date.parse(record?.expires_at as string)).toBeLessThan(Date.parse(FAR_FUTURE));
    // The dispatcher holds the token; the instance's approved agent is the Agent.
    expect(decodeJwt(dispatchedAccessToken).client_id).toBe("ap-agent");
    expect((decodeJwt(dispatchedAccessToken).cnf as { jkt?: string }).jkt).toBe(dispatcherJkt);
    expect(record?.client_id).toBe("subagent-invoice-extractor");

    // @spec mission-template#dispatch-handoff: the handoff, then the Agent's
    // redemption under its own key.
    const handed = await handoff(dispatchedAccessToken);
    const handedBody = (await handed.json()) as { access_token?: string; issued_token_type?: string };
    expect(handed.status, JSON.stringify(handedBody)).toBe(200);
    expect(handedBody.issued_token_type).toBe(JWT_TOKEN_TYPE);
    const redeemed = await redeemHandoff(handedBody.access_token as string);
    const redeemedBody = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
    agentAccessToken = redeemedBody.access_token as string;
    const agentClaims = decodeJwt(agentAccessToken);
    expect(agentClaims.client_id).toBe("subagent-invoice-extractor");
    // #1157 (D358): the redeemed token is the Agent's delegation handle.
    expect(agentClaims.aud).toBe("subagent-invoice-extractor");
    expect((agentClaims.cnf as { jkt?: string }).jkt).toBe(agentJkt);
    expect((agentClaims.mission as { id?: string }).id).toBe(dispatchedMissionId);

    const res = await asyncDelegate(agentAccessToken);
    const body = (await res.json()) as {
      access_token?: string;
      token_type?: string;
      refresh_token?: string;
      error?: string;
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.token_type).toBe("DPoP");
    expect(typeof body.refresh_token).toBe("string");
    familyRefreshToken = body.refresh_token as string;
    // The minted access token never outlives the Mission (absolute-lifetime clamp).
    const atExp = decodeJwt(body.access_token as string).exp as number;
    expect(atExp).toBeLessThanOrEqual(missionExp);

    // A disconnected refresh yields a FRESH access token + a rotated refresh token.
    const refreshed = await refreshFamily(familyRefreshToken);
    const rbody = (await refreshed.json()) as { access_token?: string; token_type?: string; refresh_token?: string };
    expect(refreshed.status, JSON.stringify(rbody)).toBe(200);
    expect(rbody.token_type).toBe("DPoP");
    expect(typeof rbody.access_token).toBe("string");
    expect(rbody.refresh_token).not.toBe(familyRefreshToken); // mandatory rotation
    expect((decodeJwt(rbody.access_token as string).mission as { id?: string })?.id).toBe(dispatchedMissionId);
  });

  it("step 3 (dispatched run): the dispatcher hands the instance to its Agent, which narrows its token to the resource, clamped to its expiry", async () => {
    const record = as.kernel.get(dispatchedMissionId);
    // The Mission's absolute lifetime is bounded by the template (well below FAR_FUTURE).
    const missionExp = Math.floor(Date.parse(record?.expires_at as string) / 1000);
    expect(Date.parse(record?.expires_at as string)).toBeLessThan(Date.parse(FAR_FUTURE));
    // The dispatcher holds the token; the instance's approved agent is the Agent.
    expect(decodeJwt(dispatchedAccessToken).client_id).toBe("ap-agent");
    expect((decodeJwt(dispatchedAccessToken).cnf as { jkt?: string }).jkt).toBe(dispatcherJkt);
    expect(record?.client_id).toBe("subagent-invoice-extractor");

    // @spec mission-template#dispatch-handoff: the handoff, then the Agent's
    // redemption under its own key.
    const handed = await handoff(dispatchedAccessToken);
    const handedBody = (await handed.json()) as { access_token?: string; issued_token_type?: string };
    expect(handed.status, JSON.stringify(handedBody)).toBe(200);
    expect(handedBody.issued_token_type).toBe(JWT_TOKEN_TYPE);
    const redeemed = await redeemHandoff(handedBody.access_token as string);
    const redeemedBody = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
    const agentToken = redeemedBody.access_token as string;
    const agentClaims = decodeJwt(agentToken);
    expect(agentClaims.client_id).toBe("subagent-invoice-extractor");
    expect((agentClaims.cnf as { jkt?: string }).jkt).toBe(agentJkt);
    expect((agentClaims.mission as { id?: string }).id).toBe(dispatchedMissionId);

    // The Agent narrows its own token to the resource: one access token, no
    // refresh token, bound to its key, never outliving the Mission.
    const res = await narrow(agentToken);
    const body = (await res.json()) as { access_token?: string; token_type?: string; refresh_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.token_type).toBe("DPoP");
    expect(body.refresh_token).toBeUndefined();
    const narrowed = decodeJwt(body.access_token as string);
    expect(narrowed.aud).toBe(RESOURCE);
    expect((narrowed.cnf as { jkt?: string }).jkt).toBe(agentJkt);
    expect((narrowed.mission as { id?: string }).id).toBe(dispatchedMissionId);
    expect(narrowed.exp as number).toBeLessThanOrEqual(missionExp);
  });

  // STEP 4: Per-action mediation. AAM Mediation Layer (PEP/PDP + egress gate).
  it("step 4 (per-action mediation): the read is permitted; remittance is out_of_authority on this mission; off-allowlist egress is refused", async () => {
    const token = tokenFactsFor(dispatchedMissionId);

    // A permitted tool call, mediated by the real PEP over the live PDP.
    const permit = await pep.enforce("get_invoice", { invoice_id: "inv-1" }, token);
    expect(permit.permitted, JSON.stringify(permit)).toBe(true);
    expect(
      pepEvidence
        .forMission(dispatchedMissionId)
        .some(
          (e) =>
            e.kind === "decision" &&
            e.content.decision === "permit" &&
            e.content.action.name === "payments:invoice.read",
        ),
    ).toBe(true);

    // The low-consequence dispatched Mission never held the external-comms
    // capability (step 2), so the PDP denies it out_of_authority: a SECOND,
    // independent line of defense behind the Dispatch-time refusal.
    const remittanceDecision = await evalAction(dispatchedMissionId, "payments:remittance.send");
    expect(remittanceDecision.decision).toBe(false);
    const remittanceAttempt = await pep.enforce("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, token);
    expect(remittanceAttempt.permitted).toBe(false);
    expect(remittanceAttempt.denial_reason ?? remittanceAttempt.refusal_reason).toBe("out_of_authority");

    // The harness egress gate: an in-process reference realization bound to the
    // dispatched Mission, over the shared scope statement.
    const egressGate = new EgressGate({
      statement: SCOPE_STATEMENT,
      missionId: dispatchedMissionId,
      readState: async () => "active",
      evidence: egressEvidence,
      emitterId: "aam-egress-gate",
      instanceEpoch: "aam-epoch",
      onRefusal: (r) => egressRefusals.push(r),
    });
    // A permitted egress (the declared inference destination) passes the gate...
    const allowed = await egressGate.request("inference_api", `${ANTHROPIC}/v1/messages`);
    expect(allowed.permitted).toBe(true);

    // ...while an off-allowlist egress is refused and recorded by the gate.
    const refused = await egressGate.request("inference_api", "https://exfil.example.com/collect");
    expect(refused.permitted).toBe(false);
    expect(refused.refusal_reason).toBe("egress_destination_unlisted:https://exfil.example.com");
    const rec = egressEvidence.all().find((e) => e.kind === "egress" && e.outcome === "refused");
    expect(rec, "an egress refusal is recorded by the gate").toBeDefined();
    expect(egressRefusals.some((r) => r.refusal_reason.startsWith("egress_destination_unlisted"))).toBe(true);
  });

  // STEP 5: The human path. AAM Agent Identity Broker (approval-gated issuance,
  // never a Dispatch) for the external-commitment capability the Template may
  // not confer.
  it("step 5 (human path): the SAME intent a Dispatch refused is approved directly by a human, with a direct approval_basis", async () => {
    const { id } = approveHumanMission(reconciliationIntent(), reconciliationProposal());
    humanMissionId = id;
    const record = as.kernel.get(humanMissionId);
    expect(record).toBeDefined();
    // A direct approval_basis: a fresh human decision, NOT template lineage.
    expect(record?.approval_basis.type).toBe("direct");
    expect(record?.template).toBeUndefined();
    expect(record?.approval_basis.consent_principal.sub).toBe("bob");
    expect(record?.subject.sub).toBe("alice"); // distinct approver (Governance D37)

    // The external-comms capability is genuinely granted here...
    expect((await evalAction(humanMissionId, "payments:remittance.send")).decision).toBe(true);

    // ...and the actual remittance now runs, mediated by the same PEP, under
    // THIS Mission, not under any Template-dispatched instance.
    const token = tokenFactsFor(humanMissionId);
    const send = await pep.enforce("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, token);
    expect(send.permitted, JSON.stringify(send)).toBe(true);
  });

  // STEP 6: Protected event -> containment. AAM Trust Ratchet (Baseline -> Restricted).
  // Targets the human-approved Mission (the one actually holding the
  // external-comms capability); the low-consequence dispatched Mission from
  // step 2 is untouched, proving containment is Mission-scoped.
  it("step 6 (containment): a trusted SOC taint report contains the human-approved mission's remittance.send; the machine-speed mission is untouched", async () => {
    const soc = as.protectedEventSources.find((s) => s.source === "svc:soc") as SeededTrustedSource;
    expect(soc, "svc:soc seeded from config").toBeDefined();
    const key = (await importJWK(soc.privateJwk, soc.alg)) as CryptoKey;
    const jws = await new SignJWT({
      type: "content.tainted_read",
      source: "svc:soc",
      observed_at: new Date().toISOString(),
      event_id: TAINT_EVENT_ID,
      mission_id: humanMissionId,
    })
      .setProtectedHeader({ alg: soc.alg, kid: soc.kid })
      .setIssuedAt()
      .sign(key);
    const res = await fetch(`${ISSUER}/missions/${humanMissionId}/protected-events`, {
      method: "POST",
      headers: { "content-type": "application/protected-event+jwt" },
      body: jws,
    });
    const body = (await res.json()) as { containment_version?: number; removed?: unknown };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.containment_version).toBe(1);
    // @spec containment#selector-matching (#1463, D606): the shipped rule is a
    // service-wide selector, so it declares `prefix` and the overlay records it.
    expect(body.removed).toEqual([{ resource: RESOURCE, resource_match: "prefix", actions: ["payments:remittance.send"] }]);

    // The PDP now denies the external-comms action authority_contained...
    const contained = await evalAction(humanMissionId, "payments:remittance.send");
    expect(contained.decision).toBe(false);
    expect(contained.context.denial_reason).toBe("authority_contained");
    expect(contained.context.containment_version).toBe(1);
    // ...while the still-permitted read action on the SAME mission stays permitted.
    expect((await evalAction(humanMissionId, "payments:invoice.read")).decision).toBe(true);

    // Mediated through the real PEP, the contained action denies authority_contained
    // (this Decision Evidence is what threads into the Activity Log in step 8)...
    const humanToken = tokenFactsFor(humanMissionId);
    const send = await pep.enforce("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, humanToken);
    expect(send.permitted).toBe(false);
    expect(send.denial_reason).toBe("authority_contained");

    // ...and the low-consequence, machine-speed dispatched Mission from step 2
    // is a DIFFERENT Mission: this containment event never named it, so its
    // read still permits, undisturbed by the human-approved mission's ratchet.
    const dispatchedToken = tokenFactsFor(dispatchedMissionId);
    const stillRead = await pep.enforce("get_invoice", { invoice_id: "inv-1" }, dispatchedToken);
    expect(stillRead.permitted).toBe(true);
    expect(as.kernel.get(dispatchedMissionId)?.containment).toBeUndefined();
  });

  // STEP 7: Restore only in a new task. AAM: capability returns via a fresh
  // human approval (a Dispatch can never restore a prohibited class either).
  it("step 7 (restore in a new task): a fresh human approval restores remittance.send; the contained Mission never does", async () => {
    const { id } = approveHumanMission(reconciliationIntent(), reconciliationProposal());
    restoredHumanMissionId = id;
    expect(restoredHumanMissionId).not.toBe(humanMissionId);
    const record = as.kernel.get(restoredHumanMissionId);
    expect(record?.approval_basis.type).toBe("direct");

    // The NEW task restores the external-comms capability.
    expect((await evalAction(restoredHumanMissionId, "payments:remittance.send")).decision).toBe(true);

    // The contained Mission never regains it mid-run.
    expect(as.kernel.get(humanMissionId)?.containment).toBeDefined();
    const stillContained = await evalAction(humanMissionId, "payments:remittance.send");
    expect(stillContained.decision).toBe(false);
    expect(stillContained.context.denial_reason).toBe("authority_contained");
  });

  // STEP 8: Activity Log. AAM Agent Activity Log (the console-bff join), over
  // BOTH missions: the machine-speed read/egress trail, and the human-approved
  // mission's ingestion -> containment -> authority_contained trail.
  it("step 8 (activity log): the dispatched mission's read+egress trail, and the human mission's ingestion -> containment -> authority_contained", () => {
    const bff = new ConsoleBff({
      kernel: as.kernel,
      ars: {} as never,
      transparency: {} as never,
      retrieveEvidence: () => undefined,
      producerJwks: { keys: [] },
      serviceJwks: { keys: [] },
      receiptFor: () => undefined,
      activity: { evidence: [pepEvidence, egressEvidence], issuerEvidence: as.issuerEvidence },
    });
    const session = bff.sessions.create("olivia", ["operator"]);

    // The machine-speed, Template-dispatched run: its own read decision + the
    // egress refusal, with Template lineage. NO containment ever touched it.
    const dispatchedRun = bff.activityLog(session, dispatchedMissionId);
    expect(dispatchedRun.mission_id).toBe(dispatchedMissionId);
    expect(dispatchedRun.lineage.template).toBeDefined();
    const dispatchedRead = dispatchedRun.entries.find(
      (e) => e.kind === "decision" && e.decision === true && e.action === "payments:invoice.read",
    );
    const dispatchedEgress = dispatchedRun.entries.find((e) => e.kind === "egress" && e.outcome === "refused");
    expect(dispatchedRead, "the dispatched mission's read decision is present").toBeDefined();
    expect(dispatchedEgress, "the egress refusal is present").toBeDefined();
    expect(dispatchedEgress?.mission_id).toBe(dispatchedMissionId);
    expect(dispatchedEgress?.scope_statement_digest).toBe(scopeDigest(SCOPE_STATEMENT));

    // The human-approved run: NO Template lineage; ingestion -> Containment
    // Evidence -> authority_contained, joined under the SAME protected event.
    const humanRun = bff.activityLog(session, humanMissionId);
    expect(humanRun.mission_id).toBe(humanMissionId);
    expect(humanRun.lineage.template).toBeUndefined();

    const entries = humanRun.entries;
    const ingestion = entries.find(
      (e) => e.kind === "ingestion" && e.action === "content.tainted_read" && e.outcome === "applied",
    );
    const containment = entries.find((e) => e.kind === "containment");
    const contained = entries.find((e) => e.kind === "decision" && e.denial_reason === "authority_contained");

    expect(ingestion, "ingestion entry present").toBeDefined();
    expect(containment, "containment entry present").toBeDefined();
    expect(contained, "authority_contained decision present").toBeDefined();

    // ingestion -> ContainmentEvidence are the SAME protected event (shared event_id),
    // and the authority_contained denial follows both in the timeline.
    expect(ingestion?.event_id).toBe(TAINT_EVENT_ID);
    expect(containment?.event_id).toBe(TAINT_EVENT_ID);
    expect(containment?.containment_version).toBe(1);
    const idxIng = entries.indexOf(ingestion!);
    const idxCont = entries.indexOf(containment!);
    const idxDen = entries.indexOf(contained!);
    expect(idxDen).toBeGreaterThan(idxIng);
    expect(idxDen).toBeGreaterThan(idxCont);

    expect(ingestion?.mission_id).toBe(humanMissionId);
  });
});
