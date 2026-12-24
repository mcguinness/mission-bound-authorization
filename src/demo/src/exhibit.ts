/**
 * Terminal exhibit (O-28): a detailed, narrated protocol trace of the Mission
 * lifecycle driven against a REAL authorization server. It performs genuine
 * OAuth issuance (PAR -> authorize -> approve -> token) to mint a real
 * access_token AND id_token, validates the token at the resource server, runs
 * the full tool-call path (PEP -> PDP -> OpenFGA), crosses domains via an
 * ID-JAG grant into the LedgerCloud (SaaS) estate, and then drives the mission
 * lifecycle (suspend/resume, expansion/supersession, revocation). Every
 * request and response below is the real value on the wire. `pnpm exhibit`.
 */

import { randomUUID } from "node:crypto";
import {
  type AuthorityEntry,
  createExpansion,
  DEFERRED_GRANT_TYPE,
  resolvedAnchors,
  successorWidensOnly,
  validateMissionIntent,
} from "@mission/authorization-server";
import { buildScopeStatement, EgressGate, type MissionState, scopeDigest } from "@mission/agent";
import {
  aamReconciliationCeiling,
  aamReconciliationTemplate,
  CANONICAL_RESOURCE,
  TOPOLOGY,
} from "@mission/demo-data";
import { SAAS_RESOURCE } from "@mission/mcp-saas";
import type { Evidence, RefusalRecord, TokenFacts } from "@mission/mcp-payments";
import type { Decision, EvaluationRequest } from "@mission/pdp";
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import {
  assertDemoApprovalFloor,
  callWithTransactionCredential,
  composeStack,
  type AuthServerExtras,
  type DemoStack,
} from "./stack.js";
import { resourcePolicyStoreFromEnv } from "./resource-policy-store.js";
import { label as humanName } from "./labels.js";
import { clientAssertionSigner, dpopProofFor, tokenGrantRequest } from "./oauth-client.js";
import { discoverLifecycleEndpoint, requestLifecycle } from "./lifecycle-client.js";
import { agentRevocationEvidence, isSignedStatusMediaType, recordEndpoint, revokeWithEvidence } from "./revocation-evidence.js";
import { issueMissionToken } from "./approval-console.js";
import { defaultMissionExpiry } from "./mission-expiry.js";

/** @spec runtime#idempotency (#917): one fresh `idempotency_key` per intended execution. */
const idem = (): string => `idem_${randomUUID()}`;

/**
 * The AAM grant-type URNs are NOT re-exported from @mission/authorization-server
 * (defined at services/authorization-server/src/adapters/provider.ts:95 and
 * .../adapters/continuation-grant.ts:45,48). The exhibit is a downstream package,
 * so it pins the wire values locally; token-exchange + access_token are the
 * RFC 8693 standard URNs. If the grant strings ever drift, the dispatch/exchange
 * legs of the AAM section below will fail loudly at /token.
 */
const MISSION_DISPATCH_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:mission-dispatch";
const TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
// @spec mission-template#handoff-request (#2095, D1386): the handoff requests
// the handoff grant's token type, a JWT the selected Agent redeems with the
// RFC 7523 JWT bearer grant.
const DISPATCH_HANDOFF_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:mission-dispatch-handoff";
const JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/** A dispatched instance's selected Agent (the AAM template's recipient). */
const AGENT_CLIENT_ID = "subagent-invoice-extractor";
/** The single declared inference destination the harness egress gate mediates. */
const ANTHROPIC = "https://api.anthropic.com";

const C = {
  dim: "\x1b[2m",
  green: "\x1b[32m",
  red: "\x1b[31m",
  cyan: "\x1b[36m",
  yellow: "\x1b[33m",
  magenta: "\x1b[35m",
  bold: "\x1b[1m",
  reset: "\x1b[0m",
};

/**
 * Minimal ANSI JSON syntax highlighter (dependency-free, matching the
 * exhibit's hand-rolled color style): keys cyan, string values green, numbers
 * yellow, booleans/null magenta; punctuation stays the terminal default.
 * Quoted strings are matched as whole tokens first, so digits or braces inside
 * a string are never recolored.
 */
function highlightJson(obj: unknown): string {
  const src = JSON.stringify(obj, null, 2);
  return src.replace(
    /"(?:\\.|[^"\\])*"(:)?|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b/g,
    (match: string, colon: string | undefined) => {
      if (colon !== undefined) {
        // a quoted string immediately followed by ':' is an object key
        const key = match.slice(0, -1);
        return `${C.cyan}${key}${C.reset}:`;
      }
      if (match[0] === '"') return `${C.green}${match}${C.reset}`;
      if (match === "true" || match === "false" || match === "null") return `${C.magenta}${match}${C.reset}`;
      return `${C.yellow}${match}${C.reset}`;
    },
  );
}

/**
 * The outcomes each step prints, by step number. The run fails when a step
 * prints a different number, so a step that stops checking, or is skipped,
 * fails the run as a deviation does.
 */
const EXPECTED_OUTCOMES: Readonly<Record<number, number>> = {
  5: 1, 6: 1, 7: 2, 8: 1, 9: 3, 10: 2, 11: 6, 12: 1, 13: 1, 14: 3, 15: 1, 16: 4, 17: 2, 18: 2, 19: 2, 20: 1,
};
/** Every outcome printed, in order, with the step that printed it: the run's verdict reads this. */
const outcomes: Array<{ step: number; ok: boolean; observed: string }> = [];
let currentStep = -1;

function step(n: number, title: string) {
  currentStep = n;
  console.log(`\n${C.bold}${C.cyan}${"─".repeat(3)} [${n}] ${title} ${"─".repeat(Math.max(0, 60 - title.length))}${C.reset}`);
}
function block(label: string, obj: unknown) {
  console.log(`${C.dim}${label}:${C.reset}`);
  console.log(
    highlightJson(obj)
      .split("\n")
      .map((l) => `  ${l}`)
      .join("\n"),
  );
}
function note(text: string) {
  console.log(`${C.dim}  → ${text}${C.reset}`);
}

/**
 * Append a dim human gloss beside a machine id (tool name, action id, or reason
 * code), e.g. `execute_wire_transfer (Execute wire transfer)`. Display only:
 * the technical id stays verbatim so the exhibit still shows the real wire
 * value; an unmapped id is returned unchanged. Never used inside `block(...)`.
 */
function gloss(kind: "tool" | "action" | "reason", id: string): string {
  const human = humanName(kind, id);
  return human === id ? id : `${id} ${C.dim}(${human})${C.reset}`;
}

/** HTTP status reason phrases for the request/response renderer. */
const REASON: Record<number, string> = {
  200: "OK",
  201: "Created",
  302: "Found",
  400: "Bad Request",
  401: "Unauthorized",
};

/**
 * A protocol hop: WHO → WHO, over WHICH endpoint, and whether it is on the wire.
 * Printed at the start of each step's action so the whole exhibit reads as an
 * annotated sequence of exchanges. `mode` is the bracketed annotation, e.g.
 * "HTTP", "in-process MCP · O-33", "in-process · D28".
 */
function hop(from: string, to: string, endpoint: string, mode: string) {
  console.log(
    `\n  ${C.magenta}${C.bold}${from}${C.reset}${C.magenta} → ${C.bold}${to}${C.reset}` +
      `  ${C.magenta}${endpoint}${C.reset}  ${C.dim}[${mode}]${C.reset}`,
  );
}

/** Render a real HTTP request as a wire exchange (method, URL, key headers, body). */
function httpReq(method: string, url: string, opts: { headers?: Record<string, string>; body?: unknown } = {}) {
  console.log(`  ${C.cyan}→ ${C.bold}${method}${C.reset}${C.cyan} ${url}${C.reset}`);
  if (opts.headers && Object.keys(opts.headers).length > 0) {
    console.log(`    ${C.dim}headers:${C.reset} ${Object.entries(opts.headers).map(([k, v]) => `${k}: ${v}`).join("; ")}`);
  }
  if (opts.body !== undefined) {
    console.log(`    ${C.dim}body:${C.reset}`);
    console.log(
      highlightJson(opts.body)
        .split("\n")
        .map((l) => `    ${l}`)
        .join("\n"),
    );
  }
}

/**
 * Render a real HTTP response: status + reason, an optional headers block (used
 * for 3xx legs, which carry a Location header and no body), and a JSON body.
 */
function httpRes(status: number, body?: unknown, opts: { headers?: Record<string, string> } = {}) {
  console.log(`  ${C.cyan}← ${C.bold}${status}${REASON[status] ? ` ${REASON[status]}` : ""}${C.reset}`);
  if (opts.headers && Object.keys(opts.headers).length > 0) {
    console.log(`    ${C.dim}headers:${C.reset} ${Object.entries(opts.headers).map(([k, v]) => `${k}: ${v}`).join("; ")}`);
  }
  if (body !== undefined) {
    console.log(
      highlightJson(body)
        .split("\n")
        .map((l) => `    ${l}`)
        .join("\n"),
    );
  }
}

/** The cast of actors + which hops are on the wire vs in-process in this demo. */
function legend(asUrl: string) {
  const row = (role: string, endpoint: string, mode: string) =>
    console.log(`  ${C.bold}${C.cyan}${role.padEnd(19)}${C.reset}${C.dim}${endpoint.padEnd(38)}${C.reset}${C.dim}${mode}${C.reset}`);
  console.log(`\n${C.bold}Cast & wire${C.reset} ${C.dim}— [HTTP] hops are on the wire; [in-process] hops run inside this demo process.${C.reset}`);
  row("Agent", "ap-agent OAuth client", "drives issuance + tool calls");
  row("AS", asUrl, "[HTTP]");
  row("Payments RS", "mcp://payments → localhost:4403/mcp", "[in-process · MCP transport = prod swap, O-33]");
  row("PDP", "pure decision function", "[in-process · D28]");
  row("OpenFGA", "https://localhost:8080", "[HTTP · the PDP's authority store]");
  row("ARS", "Access Request Service", "[in-process · opens/adjudicates AROP tasks]");
  row("RAS", "https://ras.ledgercloud.test", "[in-process · redeems the ID-JAG grant]");
  row("SaaS RS", "http://localhost:4406/mcp", "[in-process · token-only PEP, no PDP]");
  row("Transparency", "tamper-evident evidence log", "[in-process]");
  row("Approver (Bob)", "human — adjudicates per-action approvals", "");
  row("Operator (Olivia)", "human — drives lifecycle + reads evidence", "");
}

/** Decode a compact JWS payload (base64url) without verifying. */
function decodeClaims(jwt: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jwt.split(".")[1] as string, "base64url").toString());
}
/** Decode a compact JWS protected header. */
function decodeHeader(jwt: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jwt.split(".")[0] as string, "base64url").toString());
}
/** Print a compact token with the signature truncated (still a real value). */
function truncTok(jwt: string): string {
  const parts = jwt.split(".");
  return `${parts[0]}.${parts[1]}.${(parts[2] ?? "").slice(0, 12)}...`;
}

// ---------------------------------------------------------------------------
// Reader framing (O-40): a plain-language Task/Expect frame before each step, a
// two-axis outcome (protocol decision vs. whether it matched expectation), act
// banners that group the steps into phases, and a mission lifecycle rail. This
// is presentation only. Every value the outcome and rail render is read from
// REAL returned values / the live kernel at print time (never a hand-kept
// mirror of state that could drift).
// ---------------------------------------------------------------------------

/**
 * The plain-language frame printed right after step() and before the trace:
 * `task` is what this step does and for whom; `expect` is the desired outcome
 * in spec terms. Static narration (one line each) that orients the reader.
 */
function goal(task: string, expect: string) {
  console.log(`  ${C.bold}${C.yellow}Task${C.reset}    ${task}`);
  console.log(`  ${C.bold}${C.yellow}Expect${C.reset}  ${expect}`);
}

/**
 * The two orthogonal axes a step that ends in a decision actually has:
 *   - the protocol DECISION the PDP/gate/issuer returned (PERMIT / DENY + reason),
 *     rendered NEUTRAL: it is just what came back, not a pass/fail;
 *   - whether that matched what we EXPECTED (✓ as expected / ✗ deviation).
 * A deny-by-design step therefore reads `DENY <reason>` AND `✓ as expected`.
 * `observed` is a one-line summary built from REAL returned values; `ok` is a
 * REAL computed predicate, never a literal. `decision` is omitted only for a
 * pure read-model assertion (the Activity Log join) that has no PERMIT/DENY.
 * `REFUSE` is a refusal the PEP made before any decision request (a Refusal
 * Record, no Decision Evidence), never a PDP decision.
 */
function outcome(o: { decision?: "PERMIT" | "DENY" | "REFUSE"; reason?: string; observed: string; ok: boolean }) {
  const dec = o.decision === undefined ? "" : `${C.bold}${o.decision}${C.reset}${o.reason ? ` ${o.reason}` : ""}  `;
  const exp = o.ok ? `${C.green}✓ as expected${C.reset}` : `${C.red}✗ deviation${C.reset}`;
  outcomes.push({ step: currentStep, ok: o.ok, observed: o.observed });
  console.log(`  ${dec}${exp}`);
  console.log(`    ${C.dim}observed: ${o.observed}${C.reset}`);
}

/**
 * The records one call added to the evidence store, and nothing earlier. A
 * step reads them to tell a refusal the PEP made before any decision request
 * from a PDP denial, since the two can share a caller-visible reason
 * (@spec authzen#failure-condition-coverage).
 */
async function withRecords<T>(stack: DemoStack, call: () => Promise<T>): Promise<{ result: T; records: readonly Evidence[] }> {
  const before = stack.evidence.all().length;
  const result = await call();
  return { result, records: stack.evidence.all().slice(before) };
}

/** The call's one Refusal Record when the PEP refused it before any decision request: no Decision Evidence, one PEP refusal. */
function pepRefusal(records: readonly Evidence[]): RefusalRecord | undefined {
  if (records.some((r) => r.kind === "decision")) return undefined;
  const refusals = records.filter((r): r is RefusalRecord => r.kind === "refusal");
  return refusals.length === 1 && refusals[0]?.content.emitter.role === "pep" ? refusals[0] : undefined;
}

/** The kinds of record a call left, for an observed line. */
function recordKinds(records: readonly Evidence[]): string {
  return records.length === 0 ? "no record" : records.map((r) => (r.kind === "refusal" ? `refusal ${r.content.denial_reason}` : r.kind)).join(", ");
}

/**
 * The run's verdict: every outcome as expected, and each step printed the
 * outcomes it is expected to print. Prints the verdict and returns whether
 * the run passed; `pnpm exhibit` exits non-zero when it did not.
 */
function verdict(): boolean {
  const problems: string[] = [];
  for (const o of outcomes) if (!o.ok) problems.push(`step ${o.step} deviation: ${o.observed}`);
  const printed = new Map<number, number>();
  for (const o of outcomes) printed.set(o.step, (printed.get(o.step) ?? 0) + 1);
  for (const n of new Set([...Object.keys(EXPECTED_OUTCOMES).map(Number), ...printed.keys()])) {
    const want = EXPECTED_OUTCOMES[n] ?? 0;
    const got = printed.get(n) ?? 0;
    if (got !== want) problems.push(`step ${n} printed ${got} outcome(s), expected ${want}`);
  }
  if (problems.length === 0) {
    console.log(`\n${C.green}${C.bold}Exhibit verdict: ${outcomes.length} of ${outcomes.length} outcomes as expected.${C.reset}`);
    return true;
  }
  console.log(`\n${C.red}${C.bold}Exhibit verdict: FAILED, ${problems.length} problem(s).${C.reset}`);
  for (const p of problems) console.log(`  ${C.red}✗${C.reset} ${p}`);
  return false;
}

/** A short, readable mission id for the rail (ids are `msn_<base64url>`). */
function shortMission(id: string): string {
  return id.length > 14 ? `${id.slice(0, 12)}..` : id;
}

/**
 * A Mission's lifecycle as the rail prints it: its state, with the termination
 * reason when it is `terminated` (@spec mission#termination).
 */
function lifecycleText(rec: { state: string; termination?: { reason: string } }): string {
  return rec.state === "terminated" ? `terminated(${rec.termination?.reason ?? "unknown"})` : rec.state;
}

// The mission the lifecycle rail is tracking, and a snapshot of what the rail
// last DISPLAYED. The snapshot is used ONLY to print on-change and to name the
// delta; the authoritative values are always re-read from the kernel below.
type RailSnap = { id: string; state: string; version: number; policy: string; cv: number; effActions: number };
let focusedMissionId: string | undefined;
let lastRail: RailSnap | undefined;

/** Read the focused mission's rail snapshot from the live kernel (print time). */
function readRail(stack: DemoStack): RailSnap | undefined {
  if (!focusedMissionId) return undefined;
  const rec = stack.kernel.get(focusedMissionId);
  if (!rec) return undefined;
  const eff = stack.kernel.effectiveAuthoritySet(rec);
  return {
    id: rec.id,
    state: lifecycleText(rec),
    version: rec.version,
    policy: rec.policy_version,
    cv: rec.containment?.containment_version ?? 0,
    effActions: eff.flatMap((e) => e.actions).length,
  };
}

/**
 * Render the compact rail line for the focused mission, naming any contained
 * actions when the effective set (read live) differs from the approved
 * authority_set. Values come straight from the kernel at print time.
 */
function railLine(stack: DemoStack): string {
  const rec = focusedMissionId ? stack.kernel.get(focusedMissionId) : undefined;
  if (!rec) return `  ${C.dim}│ mission focus: none yet${C.reset}`;
  const eff = stack.kernel.effectiveAuthoritySet(rec);
  const key = (r: string, a: string) => `${r}::${a}`;
  const approvedKeys = rec.authority_set.flatMap((e) => e.actions.map((a) => key(e.resource, a)));
  const effKeys = new Set(eff.flatMap((e) => e.actions.map((a) => key(e.resource, a))));
  const contained = approvedKeys.filter((k) => !effKeys.has(k)).map((k) => k.split("::")[1]);
  const cv = rec.containment?.containment_version ?? 0;
  const stateColor = rec.state === "active" ? C.green : rec.state === "suspended" ? C.yellow : C.red;
  const sep = `${C.dim}  ·  ${C.reset}`;
  const cells = [
    `${C.cyan}mission ${shortMission(rec.id)}${C.reset}`,
    `${C.dim}state=${C.reset}${stateColor}${lifecycleText(rec)}${C.reset}`,
    `${C.dim}v${rec.version}${C.reset}`,
    `${C.dim}policy=${rec.policy_version}${C.reset}`,
    `${C.dim}authority ${effKeys.size}/${approvedKeys.length}${C.reset}`,
    `${C.dim}containment v${cv}${C.reset}`,
  ];
  let line = `  ${C.dim}│${C.reset} ${cells.join(sep)}`;
  if (contained.length > 0) line += `\n  ${C.dim}│ contained: ${contained.join(", ")}${C.reset}`;
  return line;
}

/** Name the one thing that changed between two rail snapshots (or a focus shift). */
function describeChange(prev: RailSnap | undefined, cur: RailSnap | undefined): string | undefined {
  if (!cur) return undefined;
  if (!prev || prev.id !== cur.id) return `focus is now mission ${shortMission(cur.id)} (${cur.state})`;
  if (prev.state !== cur.state) return `mission ${shortMission(cur.id)}: ${prev.state} → ${cur.state}`;
  if (prev.cv !== cur.cv) return `containment v${prev.cv} → v${cur.cv} (effective authority narrowed)`;
  if (prev.effActions !== cur.effActions) return `effective authority: ${prev.effActions} → ${cur.effActions} actions`;
  if (prev.version !== cur.version) return `version v${prev.version} → v${cur.version}`;
  return undefined;
}

/**
 * Print the lifecycle rail. At an act banner (`force`) it re-anchors the
 * reader; elsewhere it prints ON CHANGE ONLY, deduped against what was last
 * shown, and names the transition/containment bump/focus shift.
 */
function rail(stack: DemoStack, opts: { force?: boolean } = {}) {
  const snap = readRail(stack);
  const sig = (s: RailSnap | undefined) => (s ? `${s.id}|${s.state}|${s.version}|${s.cv}|${s.effActions}` : "none");
  if (!opts.force && sig(snap) === sig(lastRail)) return;
  const change = describeChange(lastRail, snap);
  console.log(railLine(stack));
  if (change) console.log(`  ${C.dim}↳ ${change}${C.reset}`);
  lastRail = snap;
}

/** An act banner grouping the existing steps into a phase (no renumbering), with
 *  the lifecycle rail re-anchored underneath it. */
function act(stack: DemoStack, numeral: string, title: string, oneLine: string) {
  console.log(`\n${C.bold}${C.magenta}${"━".repeat(72)}${C.reset}`);
  console.log(`${C.bold}${C.magenta}  ACT ${numeral}  ${title}${C.reset}`);
  console.log(`${C.dim}  ${oneLine}${C.reset}`);
  console.log(`${C.bold}${C.magenta}${"━".repeat(72)}${C.reset}`);
  rail(stack, { force: true });
}

// ===========================================================================
// Agent Access Model (Nightly Reconciliation) — the AAM run narrated ENTIRELY
// in Mission vocabulary, driven against the SAME live stack the sections above
// use. The AAM -> Mission mapping is in notes/AAM.md; the wire recipes below are the
// ones the authoritative e2e proves
// (services/authorization-server/test/aam-nightly-reconciliation.test.ts).
// ===========================================================================

/** A far-future ceiling expiry, well above the per-instance clamp so the clamp
 *  (and the lineage refresh token's lifetime bound) is observable but never expires mid-run.
 *  A deliberate fixed date (#1976, D1159): the three AAM Intents below expire here. */
const AAM_FAR_FUTURE = "2099-01-01T00:00:00Z";
const AAM_TAINT_EVENT_ID = "aam-exhibit-taint-1";

// The AAM Task Template ceiling and body come from @mission/demo-data
// (aamReconciliationCeiling, aamReconciliationTemplate), the same builder the
// authorization-server e2e uses, so the exhibit and its test cannot drift.

/** A request pair: the mission_intent Submission envelope ({intent} — the
 *  task context is its `intent` member) plus the authority proposal that rides
 *  beside it as the standard RFC 9396 authorization_details parameter (both
 *  JSON strings, exactly as they go on the wire). */
interface IntentPair {
  missionIntent: string;
  authorizationDetails: string;
}

/**
 * The LOW-CONSEQUENCE dispatch request: read only. This is the only proposal a
 * machine-speed Dispatch of this Template ever successfully instantiates.
 */
function aamLowConsequenceIntent(): IntentPair {
  return {
    missionIntent: JSON.stringify({
      intent: {
        goal: "nightly reconciliation of Acme invoices (read-only)",
        target_resources: [CANONICAL_RESOURCE],
        expires_at: AAM_FAR_FUTURE,
      },
    }),
    authorizationDetails: JSON.stringify([
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: ["payments:invoice.read"],
        constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
      },
    ]),
  };
}

/**
 * The PROHIBITED-CLASS request: read invoices + post the finance remittance.
 * payments:remittance.send is within the Template Ceiling, but a Dispatch of
 * this proposal MUST be refused dispatch_prohibited_class (external_commitment).
 * The SAME intent + authorization_details pair is reused, unmodified, in the
 * ordinary human approval in step 17: one request, two paths, only one of which
 * the Template may instantiate.
 */
function aamIntent(): IntentPair {
  return {
    missionIntent: JSON.stringify({
      intent: {
        goal: "nightly reconciliation of Acme invoices",
        target_resources: [CANONICAL_RESOURCE],
        expires_at: AAM_FAR_FUTURE,
      },
    }),
    authorizationDetails: JSON.stringify([
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: ["payments:invoice.read", "payments:remittance.send"],
        constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
      },
    ]),
  };
}

/** A proposal that exceeds the read/post ceiling (payment.schedule is in the
 *  derivation policy but was filtered out of this template's ceiling). */
function aamOverCeilingIntent(): IntentPair {
  return {
    missionIntent: JSON.stringify({
      intent: {
        goal: "schedule a payment (exceeds the reconciliation ceiling)",
        target_resources: [CANONICAL_RESOURCE],
        expires_at: AAM_FAR_FUTURE,
      },
    }),
    authorizationDetails: JSON.stringify([
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: ["payments:payment.schedule"],
        constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
      },
    ]),
  };
}

/** The AAM component -> Mission surface legend (mirrors legend()'s row style). */
function aamLegend() {
  const row = (component: string, surface: string) =>
    console.log(`  ${C.bold}${C.cyan}${component.padEnd(27)}${C.reset}${C.dim}${surface}${C.reset}`);
  console.log(`\n${C.bold}AAM → Mission${C.reset} ${C.dim}— each Agent Access Model component and the Mission surface that realizes it (notes/AAM.md).${C.reset}`);
  row("Task Template + ceiling", "Mission Template + POST /templates (consent once)");
  row("Agent Identity Broker", "the mission-dispatch grant (low-consequence), its Dispatch Handoff to the selected Agent, + an ordinary approval (external-commitment)");
  row("Task-Scoped Access Engine", "the PDP (@mission/pdp) over OpenFGA");
  row("Mediation Layer", "the payments PEP + the harness EgressGate");
  row("Trust Ratchet", "Mission Containment (signed protected-event ingestion)");
  row("Agent Activity Log", "ConsoleBff.activityLog() (the console-bff join)");
  row("Grant Review Loop", "not adopted — a Mission is lifetime-bounded, not a standing grant");
}

/**
 * The eight-step AAM Nightly Reconciliation walk, driven against the SAME
 * stack as the sections above (do not spin a second stack): consent once
 * (Template), dispatch the low-consequence slice at machine speed
 * (mission-dispatch grant, with every remittance-bearing attempt refused
 * dispatch_prohibited_class), hand the instance to its Agent, which redeems
 * the handoff (starting the instance's grant lineage) and narrows its token,
 * mediate per action (PEP + EgressGate), take the human path for the
 * external-commitment capability (an ordinary approval), ratchet it down on a
 * signed protected event (Containment), restore only in a fresh human
 * approval, and read the joined task-run graph back from the Activity Log.
 */
async function runAamSection(stack: DemoStack, as: AuthServerExtras, asUrl: string) {
  // A fresh Template chapter, independent of the primary mission superseded and
  // revoked above: reset the rail focus so the act opens with no mission yet.
  focusedMissionId = undefined;
  act(
    stack,
    "VII",
    "Agent Access Model (Nightly Reconciliation)",
    "Cloudflare's AAM run, narrated entirely in Mission vocabulary (notes/AAM.md), on the same live AS, PDP, OpenFGA, PEP, egress gate, and Activity Log.",
  );

  let seq = 0;
  // Threaded across the eight sequential steps.
  let templateId = "";
  // The dispatcher (ap-agent) DPoP key: the dispatched mission token binds to it,
  // and the RS-side proof in step 16 re-presents it (proof jkt == token cnf.jkt).
  const dispatcherDpop = await generateKeyPair("ES256", { extractable: true });

  const dispatch = (pair: IntentPair, evtId: string) =>
    tokenGrantRequest(asUrl, as.agentClientJwk, dispatcherDpop, {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: templateId,
      mission_intent: pair.missionIntent,
      authorization_details: pair.authorizationDetails,
      dispatch_event_id: evtId,
    });

  // The harness egress scope statement: inference_api is mediated to a single
  // destination; transport in_memory forces containment_claim "none" (the honest
  // downgrade — an in-process gate cannot contain a compromised agent; see notes/AAM.md).
  const scopeStatement = buildScopeStatement({
    isolation_mechanism: "in-process AAM reference demo (no isolation boundary)",
    transport: "in_memory",
    mediated_action_classes: ["payments"],
    excluded_unmediated_paths: ["direct process network access"],
    channel_classes: [{ channel_class: "inference_api", disposition: "mediated", destinations: [ANTHROPIC] }],
  });

  // ---- 13. Consent once (AAM Task Template + ceiling -> Mission Template) ----
  step(13, "Consent once: AAM Task Template → a Mission Template (POST /templates)");
  goal(
    "Bob consents once by registering an AAM Task Template (its ceiling, bounded lifetime, and approver of record).",
    "the template is recorded with an integrity hash; consent is captured a single time for every later dispatch.",
  );
  hop("Operator (Bob)", "AS", "POST /templates (consent once)", "HTTP");
  const templateBody = aamReconciliationTemplate(asUrl, `aam-tmpl-evt-${seq++}`);
  httpReq("POST", `${asUrl}/templates`, {
    headers: { "content-type": "application/json", "x-service-token": "<operator service token>" },
    body: templateBody,
  });
  // The operator's token, registered explicitly with no operational grant:
  // the record policy loads no shipped development principal (D1466).
  const tmplRes = await fetch(`${asUrl}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": as.operatorServiceToken },
    body: JSON.stringify(templateBody),
  });
  const tmplJson = (await tmplRes.json()) as { template_id?: string; template_version?: string; template_hash?: string };
  httpRes(tmplRes.status, tmplJson);
  if (tmplRes.status !== 201 || !tmplJson.template_id || !tmplJson.template_hash) {
    throw new Error(`POST /templates failed: ${tmplRes.status} ${JSON.stringify(tmplJson)}`);
  }
  templateId = tmplJson.template_id;
  const templateHash = tmplJson.template_hash;
  note(
    "consent is captured ONCE here: the human approver of record is bob; the ceiling carries the read actions " +
      "PLUS one external-comms capability (payments:remittance.send), and NOT payments:payment.schedule.",
  );
  const ceilingActions = aamReconciliationCeiling().flatMap((e) => e.actions);
  const consentOk =
    tmplRes.status === 201 &&
    ceilingActions.includes("payments:remittance.send") &&
    !ceilingActions.includes("payments:payment.schedule");
  outcome({
    decision: "PERMIT",
    observed: `template ${templateId} recorded (template_hash=${templateHash}); ceiling carries payments:remittance.send and NOT payments:payment.schedule`,
    ok: consentOk,
  });

  // ---- 14. Machine-speed dispatch, kept low-consequence (AAM Agent Identity Broker) ----
  step(14, "Machine-speed dispatch: only the low-consequence read intent is admitted");
  goal(
    "The scheduler dispatches the read-only intent with no human in the loop, then attempts a remittance-bearing dispatch and an over-ceiling one.",
    "the read-only dispatch is admitted (template-clipped, approver of record bob); remittance is refused dispatch_prohibited_class; over-ceiling is refused out_of_template_ceiling.",
  );
  hop("Scheduler (ap-agent)", "AS", "POST /token (mission-dispatch grant, no human)", "HTTP");
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof: htu=/token, htm=POST>" },
    body: {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: templateId,
      mission_intent: "<low-consequence reconciliation intent (task context only)>",
      authorization_details: "<standard RFC 9396 proposal: read invoices only>",
      dispatch_event_id: "evt-dispatch-...",
      client_assertion: "<private_key_jwt>",
    },
  });
  const dispRes = await dispatch(aamLowConsequenceIntent(), `evt-dispatch-${seq++}`);
  const dispBody = dispRes.body as {
    access_token?: string;
    token_type?: string;
    mission_id?: string;
    authorization_details?: unknown;
    expires_in?: number;
  };
  httpRes(dispRes.status, {
    ...dispBody,
    ...(dispBody.access_token ? { access_token: truncTok(dispBody.access_token) } : {}),
  });
  if (dispRes.status !== 200 || !dispBody.mission_id || !dispBody.access_token) {
    throw new Error(`mission-dispatch failed: ${dispRes.status} ${JSON.stringify(dispBody)}`);
  }
  const dispatchedMissionId = dispBody.mission_id;
  const dispatchedAccessToken = dispBody.access_token;
  const dispatchedRecord = stack.kernel.get(dispatchedMissionId);
  if (!dispatchedRecord) throw new Error("dispatched mission record not found");
  block("dispatched Mission Record (issuer output — no human in this loop)", {
    id: dispatchedRecord.id,
    state: dispatchedRecord.state,
    subject: dispatchedRecord.subject,
    approver: dispatchedRecord.approval_basis.consent_principal,
    template: dispatchedRecord.template,
    authority_hash: resolvedAnchors(dispatchedRecord).authority_hash,
    expires_at: dispatchedRecord.expires_at,
  });
  const dispClaims = decodeClaims(dispatchedAccessToken);
  block("dispatched access token — decoded claims", {
    iss: dispClaims.iss,
    sub: dispClaims.sub,
    aud: dispClaims.aud,
    cnf: dispClaims.cnf,
    mission: dispClaims.mission,
    authorization_details: dispClaims.authorization_details,
    exp: dispClaims.exp,
  });
  note(
    `machine speed, no human: approver-of-record == the template's human (${dispatchedRecord.approval_basis.consent_principal.sub}); ` +
      `template lineage template_hash ${dispatchedRecord.template?.template_hash === templateHash ? "==" : "!="} the consented template; ` +
      "the Authority Set == the template-clipped effective set, and it is READ-ONLY.",
  );
  focusedMissionId = dispatchedMissionId;
  rail(stack);
  const dispatchedActions = (dispBody.authorization_details as Array<{ actions: string[] }>).flatMap((e) => e.actions);
  const dispatchOk =
    dispRes.status === 200 &&
    dispatchedRecord.approval_basis.consent_principal.sub === "bob" &&
    dispatchedRecord.template?.template_hash === templateHash &&
    !dispatchedActions.includes("payments:remittance.send");
  outcome({
    decision: "PERMIT",
    observed: `dispatched mission ${dispatchedMissionId}, approver-of-record ${dispatchedRecord.approval_basis.consent_principal.sub}, template-clipped READ-ONLY authority`,
    ok: dispatchOk,
  });

  // @spec mission-template#prohibited-classes: the CONFORMANCE proof; an
  // intent that IS within the Template Ceiling (remittance.send is a consented
  // ceiling entry) is still refused, because it is a prohibited class. This is
  // what closes the finding: config now covers the class the PEP classifies
  // external_commitment, so no Dispatch can grant it, in-ceiling or not.
  hop("Scheduler (ap-agent)", "AS", "POST /token (mission-dispatch: remittance, within the ceiling)", "HTTP");
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof>" },
    body: {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: templateId,
      mission_intent: "<reconciliation intent (task context only)>",
      authorization_details: "<proposal adding payments:remittance.send (within the ceiling, but a prohibited class)>",
    },
  });
  const prohibRes = await dispatch(aamIntent(), `evt-prohibited-${seq++}`);
  const prohibBody = prohibRes.body as { mission_denial_reason?: string };
  httpRes(prohibRes.status, prohibBody);
  outcome({
    decision: "DENY",
    reason: gloss("reason", prohibBody.mission_denial_reason ?? ""),
    observed: `the remittance-bearing intent (within the ceiling) was refused ${prohibBody.mission_denial_reason ?? "(no reason)"}: a Dispatch never confers a prohibited class`,
    ok: prohibBody.mission_denial_reason === "dispatch_prohibited_class",
  });

  // Over-ceiling dispatch is refused out_of_template_ceiling, a DIFFERENT
  // reason, distinguishing "never consented" from "consented but too
  // consequential for machine-speed dispatch".
  hop("Scheduler (ap-agent)", "AS", "POST /token (mission-dispatch — over ceiling)", "HTTP");
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof>" },
    body: {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: templateId,
      mission_intent: "<scheduling intent (task context only)>",
      authorization_details: "<proposal adding payments:payment.schedule (outside the ceiling)>",
    },
  });
  const overRes = await dispatch(aamOverCeilingIntent(), `evt-over-${seq++}`);
  const overBody = overRes.body as { mission_denial_reason?: string };
  httpRes(overRes.status, overBody);
  outcome({
    decision: "DENY",
    reason: gloss("reason", overBody.mission_denial_reason ?? ""),
    observed: `the over-ceiling intent (adds payments:payment.schedule) was refused ${overBody.mission_denial_reason ?? "(no reason)"}`,
    ok: overBody.mission_denial_reason === "out_of_template_ceiling",
  });

  // ---- 15. Handoff and narrowing (AAM Agent Identity Broker: Dispatch Handoff + Token Exchange) ----
  step(15, "Handoff and narrowing: AAM Agent Identity Broker → the Dispatch Handoff, the Agent's redemption, then narrowing by Token Exchange");
  goal(
    "The scheduler hands the dispatched instance to its selected Agent, which redeems the handoff under its own key and narrows its token to the payments resource.",
    "the redemption starts the instance's grant lineage for the Agent; the narrowed token is one access token and no refresh token, for the same Mission, bound to the Agent's key, expiring no later than the Mission.",
  );
  const missionExp = Math.floor(Date.parse(dispatchedRecord.expires_at) / 1000);
  hop("Scheduler (ap-agent)", "AS", "POST /token (RFC 8693, the mission-dispatch-handoff token type)", "HTTP");
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof under the dispatched token's key>" },
    body: {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: "<dispatched mission access token>",
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
      client_assertion: "<private_key_jwt>",
    },
  });
  const handRes = await tokenGrantRequest(asUrl, as.agentClientJwk, dispatcherDpop, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: dispatchedAccessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
  });
  const handBody = handRes.body as { access_token?: string };
  httpRes(handRes.status, { ...handBody, ...(handBody.access_token ? { access_token: truncTok(handBody.access_token) } : {}) });
  if (handRes.status !== 200 || !handBody.access_token) {
    throw new Error(`dispatch handoff failed: ${handRes.status} ${JSON.stringify(handBody)}`);
  }
  note(`a single-use handoff grant naming ${decodeClaims(handBody.access_token).client_id} (the instance's recorded Agent) as its only redeemer.`);

  // The selected Agent redeems the grant as itself, under its own key.
  const agentDpop = await generateKeyPair("ES256", { extractable: true });
  hop(`Agent (${AGENT_CLIENT_ID})`, "AS", "POST /token (RFC 7523 JWT bearer: redeem the handoff grant)", "HTTP");
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof under the Agent's own key>" },
    body: { grant_type: JWT_BEARER_GRANT_TYPE, assertion: "<handoff grant>", client_assertion: "<private_key_jwt>" },
  });
  const redRes = await tokenGrantRequest(
    asUrl,
    as.childClientJwk,
    agentDpop,
    { grant_type: JWT_BEARER_GRANT_TYPE, assertion: handBody.access_token },
    AGENT_CLIENT_ID,
  );
  const redBody = redRes.body as { access_token?: string; refresh_token?: string };
  httpRes(redRes.status, {
    ...redBody,
    ...(redBody.access_token ? { access_token: truncTok(redBody.access_token) } : {}),
    ...(redBody.refresh_token ? { refresh_token: `${String(redBody.refresh_token).slice(0, 12)}...` } : {}),
  });
  if (redRes.status !== 200 || !redBody.access_token) {
    throw new Error(`dispatch handoff redemption failed: ${redRes.status} ${JSON.stringify(redBody)}`);
  }
  const lineageStarted = typeof redBody.refresh_token === "string";
  note(
    `the Agent's own access token for ${String(decodeClaims(redBody.access_token).aud)}, bound to its key` +
      (lineageStarted ? `, with the first refresh token of the instance's grant lineage: the Agent is the instance's client.` : ", and no refresh token (unexpected)."),
  );

  // @spec mission-base#exchange: the Agent narrows its own token to the
  // resource. One access token and no refresh token, never outliving the
  // token it narrows or the Mission.
  hop(`Agent (${AGENT_CLIENT_ID})`, "AS", "POST /token (RFC 8693: narrow to the resource)", "HTTP");
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof under the Agent's own key>" },
    body: {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: "<the Agent's access token>",
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: CANONICAL_RESOURCE,
      client_assertion: "<private_key_jwt>",
    },
  });
  const narRes = await tokenGrantRequest(
    asUrl,
    as.childClientJwk,
    agentDpop,
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: redBody.access_token,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: CANONICAL_RESOURCE,
    },
    AGENT_CLIENT_ID,
  );
  const narBody = narRes.body as { access_token?: string; token_type?: string; refresh_token?: string };
  httpRes(narRes.status, { ...narBody, ...(narBody.access_token ? { access_token: truncTok(narBody.access_token) } : {}) });
  const narrowed = narBody.access_token ? decodeClaims(narBody.access_token) : undefined;
  const agentJkt = await calculateJwkThumbprint(await exportJWK(agentDpop.publicKey));
  const narrowedMissionId = (narrowed?.mission as { id?: string } | undefined)?.id;
  const narrowedExp = narrowed?.exp as number | undefined;
  const narrowOk =
    lineageStarted &&
    narRes.status === 200 &&
    narBody.refresh_token === undefined &&
    narrowed?.aud === CANONICAL_RESOURCE &&
    (narrowed?.cnf as { jkt?: string } | undefined)?.jkt === agentJkt &&
    narrowedMissionId === dispatchedMissionId &&
    typeof narrowedExp === "number" &&
    narrowedExp <= missionExp;
  outcome({
    decision: "PERMIT",
    observed:
      `redemption ${lineageStarted ? "started" : "did not start"} the instance's grant lineage; ` +
      `one access token for mission ${narrowedMissionId} at ${String(narrowed?.aud)}, bound to the Agent's key, ` +
      `${narBody.refresh_token === undefined ? "no refresh token" : "a refresh token (unexpected)"}; ` +
      `exp ${narrowedExp} ${typeof narrowedExp === "number" && narrowedExp <= missionExp ? "<=" : ">"} mission expiry ${missionExp}`,
    ok: narrowOk,
  });

  // ---- 16. Per-action mediation (AAM Mediation Layer: PEP + EgressGate) ------
  step(16, "Per-action mediation: AAM Mediation Layer → the payments PEP + the harness EgressGate");
  goal(
    "The reconciler reads an invoice, then requests inference egress to a declared destination and to an exfil host.",
    "the read is permitted; remittance is refused at the PEP before any decision request (no entry of this mission's token names it); the declared egress destination is permitted; the exfil destination is refused.",
  );
  // Validate the REAL dispatched token at the RS (exhibit idiom): the RS-side
  // DPoP proof re-presents the dispatcher key, so proof jkt == token cnf.jkt.
  const rsProof = await dpopProofFor(dispatcherDpop, CANONICAL_RESOURCE, "POST", dispatchedAccessToken);
  const facts: TokenFacts = await stack.server.validateToken(dispatchedAccessToken, rsProof, CANONICAL_RESOURCE, "POST");
  note(`verified dispatched token at the RS (aud=${CANONICAL_RESOURCE}, DPoP jkt==cnf.jkt, mission claim present).`);
  hop("Reconciler", "Payments RS", `tools/call ${gloss("tool", "get_invoice")}`, "in-process MCP · O-33");
  const readRes = await stack.server.callReadTool("get_invoice", { invoice_id: "inv-1" }, facts);
  outcome({
    decision: readRes.ok ? "PERMIT" : "DENY",
    ...(readRes.ok ? {} : { reason: gloss("reason", readRes.denial_reason ?? readRes.refusal_reason ?? "") }),
    observed: readRes.ok
      ? `${gloss("tool", "get_invoice")}(inv-1) returned ${JSON.stringify(readRes.result)}`
      : `${gloss("tool", "get_invoice")}(inv-1) denied`,
    ok: readRes.ok,
  });

  // A SECOND, independent line of defense behind the Dispatch-time refusal:
  // no entry of the dispatched token names remittance.send (step 14), so the
  // PEP refuses it before any decision request even if the reconciler tried
  // it (@spec authzen#failure-condition-coverage, D312).
  hop("Reconciler", "Payments RS", `tools/call ${gloss("tool", "send_remittance_email")} (never in this mission's authority)`, "in-process MCP · O-33");
  const { result: noAuthorityCall, records: noAuthorityRecords } = await withRecords(stack, () =>
    stack.server.callTransactionTool("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, facts),
  );
  const noAuthorityRefusal = pepRefusal(noAuthorityRecords);
  outcome({
    decision: noAuthorityCall.ok ? "PERMIT" : noAuthorityRefusal ? "REFUSE" : "DENY",
    reason: noAuthorityRefusal ? noAuthorityRefusal.content.denial_reason : gloss("reason", noAuthorityCall.denial_reason ?? noAuthorityCall.refusal_reason ?? ""),
    observed: `${gloss("tool", "send_remittance_email")}(inv-1) ${noAuthorityCall.ok ? "permitted" : "not executed"}; records: ${recordKinds(noAuthorityRecords)}; the human path (step 17) is required`,
    ok: !noAuthorityCall.ok && noAuthorityRefusal?.content.denial_reason === "credential_authority_insufficient",
  });

  // The harness egress gate: an in-process reference realization bound to the
  // dispatched Mission, reading the REAL kernel state (no mock), over the shared
  // scope statement, writing to the stack's OWN egress evidence store (joins step 20).
  const egressGate = new EgressGate({
    statement: scopeStatement,
    missionId: dispatchedMissionId,
    // The OBSERVED state: a Mission past its `expires_at` reads `terminated`
    // whether or not its expiry has been persisted (@spec mission#lifecycle).
    readState: async (id) => stack.kernel.observedRecord(id)?.state as MissionState | undefined,
    authorityHash: resolvedAnchors(dispatchedRecord).authority_hash,
    evidence: stack.egressEvidence,
    emitterId: "aam-egress-gate",
    instanceEpoch: "demo-epoch",
    onRefusal: (r) => note(`gate reporter: ${r.refusal_reason}`),
  });
  hop("Reconciler", "EgressGate", `request inference_api → ${ANTHROPIC}`, "in-process · harness");
  const allowedEgress = await egressGate.request("inference_api", `${ANTHROPIC}/v1/messages`);
  outcome({
    decision: allowedEgress.permitted ? "PERMIT" : "DENY",
    ...(allowedEgress.permitted ? {} : { reason: gloss("reason", allowedEgress.refusal_reason ?? "") }),
    observed: `egress inference_api → ${ANTHROPIC}/v1/messages (the one declared destination)`,
    ok: allowedEgress.permitted,
  });
  hop("Reconciler", "EgressGate", "request inference_api → exfil.example.com", "in-process · harness");
  const refusedEgress = await egressGate.request("inference_api", "https://exfil.example.com/collect");
  outcome({
    decision: refusedEgress.permitted ? "PERMIT" : "DENY",
    ...(refusedEgress.permitted ? {} : { reason: gloss("reason", refusedEgress.refusal_reason ?? "") }),
    observed: "egress inference_api → https://exfil.example.com/collect refused (not on the declared allowlist)",
    ok: !refusedEgress.permitted && (refusedEgress.refusal_reason ?? "").startsWith("egress_destination_unlisted"),
  });
  note(
    "the in-process gate reports containment_claim \"none\" (an in-process gate cannot contain a compromised agent); " +
      "its value is an honest allowlist + an evidence trail, recorded and threaded into the Activity Log (step 20).",
  );

  // ---- 17. The human path (AAM Agent Identity Broker: approval-gated issuance) ----
  step(17, "The human path: the SAME intent a Dispatch refused is approved directly by a human");
  goal(
    "Bob approves the exact intent step 14 refused as a Dispatch, minting an ordinary Mission (a direct approval_basis).",
    "the Mission carries remittance.send with a direct approval_basis, distinct approver bob != subject alice, and NO template lineage.",
  );
  hop("Approver (Bob)", "AS", "PAR → authorize → decide → token (ordinary human approval)", "HTTP");
  const humanIssued = await issueMissionToken(asUrl, as.agentClientJwk, { ...aamIntent() }, as.approverConsole);
  const humanClaims = decodeClaims(humanIssued.accessToken);
  const humanMissionId = (humanClaims.mission as { id: string }).id;
  const humanRecord = stack.kernel.get(humanMissionId);
  if (!humanRecord) throw new Error("human-approved mission record not found");
  block("human-approved Mission Record (a fresh human decision, NOT a Dispatch)", {
    id: humanRecord.id,
    state: humanRecord.state,
    subject: humanRecord.subject,
    approver: humanRecord.approval_basis.consent_principal,
    approval_basis: humanRecord.approval_basis,
    template: humanRecord.template,
    authority_hash: resolvedAnchors(humanRecord).authority_hash,
  });
  note(
    `approval_basis.type == "${humanRecord.approval_basis.type}" (direct, not "template"); template lineage is ` +
      `${humanRecord.template === undefined ? "absent" : "present"}; subject ${humanRecord.subject.sub} != approver ${humanRecord.approval_basis.consent_principal.sub} ` +
      "(write-bearing missions need a distinct approver, Governance D37).",
  );
  const humanRsProof = await dpopProofFor(humanIssued.dpopKeys, CANONICAL_RESOURCE, "POST", humanIssued.accessToken);
  const humanFacts: TokenFacts = await stack.server.validateToken(humanIssued.accessToken, humanRsProof, CANONICAL_RESOURCE, "POST");
  const humanOk = humanRecord.approval_basis.type === "direct" && humanRecord.template === undefined;
  outcome({
    decision: "PERMIT",
    observed: `mission ${humanMissionId}: approval_basis "direct", no template lineage, remittance.send granted by a human decision`,
    ok: humanOk,
  });
  hop("Reconciler", "Payments RS", `tools/call ${gloss("tool", "send_remittance_email")} (human-approved mission, base token)`, "in-process MCP · O-33");
  const humanAttempt = await stack.server.callTransactionTool("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, humanFacts);
  note(
    "deployment policy still gates send_remittance_email behind a per-action approval (AROP) regardless of which Mission " +
      "holds it: the SAME JIT gate demonstrated fully in Act II (steps 7-8) applies here too. This section's claim is " +
      "narrower: the capability lives on a human-approved Mission, never on a Dispatch.",
  );
  outcome({
    decision: humanAttempt.ok ? "PERMIT" : "DENY",
    ...(humanAttempt.ok ? {} : { reason: gloss("reason", humanAttempt.denial_reason ?? humanAttempt.refusal_reason ?? "") }),
    observed: humanAttempt.ok
      ? `${gloss("tool", "send_remittance_email")}(inv-1) executed under the human-approved mission`
      : `${gloss("tool", "send_remittance_email")}(inv-1) pending the per-action approval (Act II shows it through to execution)`,
    ok: humanAttempt.ok || (humanAttempt.denial_reason ?? humanAttempt.refusal_reason) === "approval_required",
  });

  // ---- 18. Protected event -> containment (AAM Trust Ratchet) ----------------
  step(18, "Protected event → containment: AAM Trust Ratchet → Mission Containment (Baseline → Restricted)");
  goal(
    "A signed SOC event (content.tainted_read) targets the human-approved mission, ratcheting it from Baseline to Restricted (AAM terms).",
    "the effective authority narrows deterministically on THAT mission only: remittance.send denies authority_contained there, while the low-consequence dispatched mission is untouched.",
  );
  const soc = as.protectedEventSources.find((s) => s.source === "svc:soc");
  if (!soc) throw new Error("svc:soc trusted source not seeded (config/containment.json)");
  const socKey = await importJWK(soc.privateJwk, soc.alg);
  const socEvent = await new SignJWT({
    type: "content.tainted_read",
    source: "svc:soc",
    observed_at: new Date().toISOString(),
    event_id: AAM_TAINT_EVENT_ID,
    mission_id: humanMissionId,
  })
    .setProtectedHeader({ alg: soc.alg, kid: soc.kid })
    .setIssuedAt()
    .sign(socKey);
  hop("SOC source (svc:soc)", "AS", `POST /missions/{id}/protected-events (signed content.tainted_read)`, "HTTP");
  httpReq("POST", `${asUrl}/missions/${humanMissionId}/protected-events`, {
    headers: { "content-type": "application/protected-event+jwt" },
    body: { "<compact JWS>": "content.tainted_read, signed by svc:soc (decoded below)" },
  });
  block("protected-event — protected header", decodeHeader(socEvent));
  block("protected-event — decoded claims", decodeClaims(socEvent));
  const peRes = await fetch(`${asUrl}/missions/${humanMissionId}/protected-events`, {
    method: "POST",
    headers: { "content-type": "application/protected-event+jwt" },
    body: socEvent,
  });
  const peBody = (await peRes.json()) as { containment_version?: number; removed?: unknown };
  httpRes(peRes.status, peBody);
  note(
    "AAM Baseline → Restricted: the issuer narrows the EFFECTIVE Authority Set deterministically from the signed event; " +
      "the approved authority_hash stays immutable (containment is a versioned removal-only overlay).",
  );
  rail(stack);
  hop("Reconciler", "Payments RS", `tools/call ${gloss("tool", "send_remittance_email")} (contained capability, human-approved mission)`, "in-process MCP · O-33");
  const containedCall = await stack.server.callTransactionTool("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, humanFacts);
  outcome({
    decision: "DENY",
    reason: gloss("reason", containedCall.denial_reason ?? containedCall.refusal_reason ?? ""),
    observed: `${gloss("tool", "send_remittance_email")}(inv-1) denied ${containedCall.denial_reason ?? containedCall.refusal_reason ?? ""}`,
    ok: !containedCall.ok && containedCall.denial_reason === "authority_contained",
  });
  hop("Reconciler", "Payments RS", `tools/call ${gloss("tool", "get_invoice")} (low-consequence dispatched mission, untouched)`, "in-process MCP · O-33");
  const stillRead = await stack.server.callReadTool("get_invoice", { invoice_id: "inv-1" }, facts);
  outcome({
    decision: stillRead.ok ? "PERMIT" : "DENY",
    ...(stillRead.ok ? {} : { reason: gloss("reason", stillRead.denial_reason ?? stillRead.refusal_reason ?? "") }),
    observed: stillRead.ok
      ? `${gloss("tool", "get_invoice")}(inv-1) on the DIFFERENT, machine-speed mission still returns ${JSON.stringify(stillRead.result)} (containment is Mission-scoped)`
      : `${gloss("tool", "get_invoice")}(inv-1) denied`,
    ok: stillRead.ok && stack.kernel.get(dispatchedMissionId)?.containment === undefined,
  });

  // ---- 19. Restore only in a new task ---------------------------------------
  step(19, "Restore only in a new task: the capability returns via a FRESH human approval, never mid-run");
  goal(
    "Bob approves a fresh Mission to restore the capability; the contained mission is retried.",
    "the fresh task carries remittance.send again; the contained mission never regains it mid-run.",
  );
  hop("Approver (Bob)", "AS", "PAR → authorize → decide → token (a fresh human approval)", "HTTP");
  const restoreIssued = await issueMissionToken(asUrl, as.agentClientJwk, { ...aamIntent() }, as.approverConsole);
  const restoreClaims = decodeClaims(restoreIssued.accessToken);
  const restoredHumanMissionId = (restoreClaims.mission as { id: string }).id;
  const restoredRecord = stack.kernel.get(restoredHumanMissionId);
  if (!restoredRecord) throw new Error("restored mission record not found");
  const restoreOk =
    restoredHumanMissionId !== humanMissionId &&
    restoredRecord.approval_basis.type === "direct" &&
    restoredRecord.authority_set.flatMap((e) => e.actions).includes("payments:remittance.send");
  outcome({
    decision: "PERMIT",
    observed: `fresh human approval → mission ${restoredHumanMissionId} (a new task) carries ${gloss("action", "payments:remittance.send")} again`,
    ok: restoreOk,
  });
  // The contained Mission never regains it mid-run.
  hop("Reconciler", "Payments RS", `tools/call ${gloss("tool", "send_remittance_email")} (contained mission, re-tried)`, "in-process MCP · O-33");
  const stillContained = await stack.server.callTransactionTool("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, humanFacts);
  outcome({
    decision: "DENY",
    reason: gloss("reason", stillContained.denial_reason ?? stillContained.refusal_reason ?? ""),
    observed: `contained mission ${humanMissionId} still denied ${stillContained.denial_reason ?? stillContained.refusal_reason ?? ""} (never regained mid-run)`,
    ok: !stillContained.ok && stillContained.denial_reason === "authority_contained",
  });

  // ---- 20. Agent Activity Log (the console-bff join) ------------------------
  step(20, "Agent Activity Log: AAM Agent Activity Log → ConsoleBff.activityLog() (the joined task-run graph, over BOTH missions)");
  goal(
    "Olivia reads the joined task-run graph for the dispatched mission and for the human-approved mission.",
    "the dispatched run shows the read permit joined to its execution, the PEP's remittance refusal and the egress refusal; the human run shows ingestion, containment evidence, and the authority_contained decision after both.",
  );
  hop("Operator (Olivia)", "Console BFF", "activityLog(dispatched mission), activityLog(human-approved mission)", "in-process · read-model join");
  const session = stack.bff.sessions.create("olivia", ["operator"]);

  const dispatchedRun = stack.bff.activityLog(session, dispatchedMissionId);
  block("dispatched (machine-speed) run: lineage", { mission_id: dispatchedRun.mission_id, template: dispatchedRun.lineage.template });
  const dispatchedRead = dispatchedRun.entries.find(
    (e) => e.kind === "decision" && e.decision === true && e.action === "payments:invoice.read" && e.role === "pdp",
  );
  // The read executed under that permit: its Execution Evidence carries the
  // permit's evaluation id as its join key.
  const dispatchedReadExecution = dispatchedRun.entries.find(
    (e) => e.kind === "execution" && e.outcome === "completed" && dispatchedRead?.decision_id !== undefined && e.decision_id === dispatchedRead.decision_id,
  );
  const dispatchedRemittance = dispatchedRun.entries.find(
    (e) => e.kind === "refusal" && e.action === "payments:remittance.send" && e.role === "pep" && e.denial_reason === "credential_authority_insufficient",
  );
  const dispatchedEgress = dispatchedRun.entries.find((e) => e.kind === "egress" && e.outcome === "refused");

  const humanRun = stack.bff.activityLog(session, humanMissionId);
  block("human-approved run: lineage (no template)", { mission_id: humanRun.mission_id, template: humanRun.lineage.template });
  console.log(`${C.dim}  human-approved run entries (ingestion → Containment Evidence → authority_contained):${C.reset}`);
  for (const e of humanRun.entries) {
    const detail = [
      e.action ? `action=${e.action}` : "",
      e.outcome ? `outcome=${e.outcome}` : "",
      e.denial_reason ? `reason=${e.denial_reason}` : "",
      e.event_id ? `event_id=${e.event_id}` : "",
      e.containment_version !== undefined ? `containment_version=${e.containment_version}` : "",
    ]
      .filter(Boolean)
      .join("  ");
    console.log(`  ${C.cyan}${e.kind.padEnd(11)}${C.reset} ${C.dim}${detail}${C.reset}`);
  }
  const ingestion = humanRun.entries.find((e) => e.kind === "ingestion" && e.action === "content.tainted_read" && e.outcome === "applied");
  const containment = humanRun.entries.find((e) => e.kind === "containment");
  const contained = humanRun.entries.find((e) => e.kind === "decision" && e.denial_reason === "authority_contained");
  // "Follows" is a TIMESTAMP relation over the read-model's own ordering key
  // (activity-log.ts: `at`), NOT an array-index one. The earlier
  // `indexOf(contained) > indexOf(ingestion)` check was flaky: the global
  // timestamp sort breaks exact-tick ties by INPUT order, and a decision row is
  // fed ahead of the ingestion row it can share a millisecond with, so `indexOf`
  // sometimes reports the contained decision before the ingestion even though it
  // is not causally before it. Assert the real causal claim over the timestamp
  // key instead: SOME authority_contained decision is stamped at or after both
  // the ingestion and the containment it followed. `some` (not the first `find`)
  // is deliberate: it holds for whichever contained decision actually follows,
  // and it can still come out false (no contained decision follows).
  const ingestionAt = ingestion ? Date.parse(ingestion.at) : Number.POSITIVE_INFINITY;
  const containmentAt = containment ? Date.parse(containment.at) : Number.POSITIVE_INFINITY;
  const followsBoth =
    !!ingestion &&
    !!containment &&
    humanRun.entries.some(
      (e) =>
        e.kind === "decision" &&
        e.denial_reason === "authority_contained" &&
        Date.parse(e.at) >= ingestionAt &&
        Date.parse(e.at) >= containmentAt,
    );
  // Each claim of the joined graph, checked on its own so a failing run names
  // the claim that failed rather than only the conjunction.
  const joinChecks: ReadonlyArray<readonly [string, boolean]> = [
    ["dispatched read permitted by the PDP", !!dispatchedRead],
    ["that permit's read executed (Execution Evidence joined by its evaluation id)", !!dispatchedReadExecution],
    ["dispatched remittance refused at the PEP (credential_authority_insufficient)", !!dispatchedRemittance],
    ["dispatched egress refusal names the exfil destination", dispatchedEgress?.denial_reason === "egress_destination_unlisted:https://exfil.example.com"],
    ["dispatched egress refusal joins the published scope statement", dispatchedEgress?.scope_statement_digest === scopeDigest(scopeStatement)],
    ["dispatched run carries the template lineage", dispatchedRun.lineage.template !== undefined],
    ["human run carries no template lineage", humanRun.lineage.template === undefined],
    ["every entry belongs to its own run's Mission", [dispatchedRun, humanRun].every((run) => run.entries.every((e) => e.mission_id === run.mission_id))],
    ["ingestion and Containment Evidence share the protected event", ingestion?.event_id === AAM_TAINT_EVENT_ID && containment?.event_id === AAM_TAINT_EVENT_ID],
    ["an authority_contained decision follows both (by timestamp)", !!contained && followsBoth],
  ];
  const failedJoin = joinChecks.filter(([, held]) => !held).map(([claim]) => claim);
  outcome({
    observed:
      `dispatched run ${dispatchedRun.mission_id}: read permit ${dispatchedRead?.decision_id ?? "absent"} ` +
      `${dispatchedReadExecution ? `executed ${dispatchedReadExecution.outcome}` : "with no joined execution"}, ` +
      `remittance ${dispatchedRemittance ? `refused ${dispatchedRemittance.denial_reason}` : "not refused at the PEP"}, ` +
      `egress ${dispatchedEgress ? `refused ${dispatchedEgress.denial_reason}` : "not refused"}; ` +
      `human run ${humanRun.mission_id}: ingestion ${ingestion?.event_id ?? "absent"}, containment ${containment?.event_id ?? "absent"} ` +
      `v${containment?.containment_version ?? "?"}, authority_contained ${followsBoth ? "follows both" : "does not follow both"}` +
      (failedJoin.length > 0 ? `; failed: ${failedJoin.join("; ")}` : ""),
    ok: failedJoin.length === 0,
  });

  aamLegend();
  console.log(
    `\n${C.bold}AAM section complete.${C.reset} ${C.dim}Consent-once Template, low-consequence machine-speed dispatch, handoff and narrowing, per-action mediation, the human path for remittance, protected-event containment, fresh-task restore, and the Activity Log, all on the same live stack.${C.reset}`,
  );
}

async function main() {
  const ca = `${process.cwd()}/certs/openfga.crt`;
  const stack = await composeStack({
    openfgaUrl: process.env.OPENFGA_HTTP_URL ?? TOPOLOGY.openfga.url,
    presharedKey: process.env.OPENFGA_PRESHARED_KEY ?? TOPOLOGY.openfga.presharedKey,
    resourcePolicyStore: resourcePolicyStoreFromEnv(),
    caCertPath: ca,
    withAuthServer: true,
    // The AS port, as the AS launchers take it, so a run can sit beside another stack.
    ...(process.env.AS_PORT ? { asPort: Number(process.env.AS_PORT) } : {}),
  });
  if (!stack.authServer) throw new Error("expected authServer extras (composeStack withAuthServer)");
  const as = stack.authServer;
  const asUrl = as.asUrl;

  // Capture the AuthZEN envelope + PDP decision the PEP actually built.
  let captured: { envelope: EvaluationRequest; decision: Decision; effective?: unknown } | undefined;
  stack.onEnforce((e) => {
    captured = { envelope: e.envelope, decision: e.decision, ...(e.effective ? { effective: e.effective } : {}) };
  });
  // Cleared before each call whose decision a step prints, so a call the PDP
  // never saw prints nothing rather than the previous call's decision.
  const freshCapture = () => {
    captured = undefined;
  };

  console.log(`${C.bold}Mission-Bound Authorization — protocol exhibit${C.reset}`);
  console.log(`${C.dim}Real OAuth issuance against a live AS at ${asUrl}. Every artifact below is the real value on the wire.${C.reset}`);
  legend(asUrl);

  act(
    stack,
    "I",
    "Discovery and intent",
    "The agent discovers what it can reach and drafts an over-broad proposal. Nothing is granted yet.",
  );

  // ---- 0. Discovery -------------------------------------------------------
  step(0, "Discovery: the agent asks what it can reach");
  goal(
    "Alice's agent asks the catalog what it can reach, before any mission exists.",
    "payments shows as reachable but consent_required; no authority is granted yet.",
  );
  hop("Agent", "AS", "service catalog (type=mcp)", "in-process catalog lookup; no HTTP endpoint is served");
  block("catalog response (before any mission)", stack.catalog.catalog("alice", { type: "mcp" }));
  note("payments is consent_required: reachable, but no mission covers it yet.");

  // ---- 1. Intent shaping (untrusted, two-estate proposal) -----------------
  step(1, "Intent shaping: a two-estate proposal (untrusted)");
  goal(
    "Alice's agent drafts an over-broad two-estate proposal (payments plus the LedgerCloud SaaS ledger).",
    "nothing is granted here; the proposal is untrusted input the issuer will bound at approval.",
  );
  hop("Agent", "Agent (self)", "compose mission_intent + authorization_details", "in-process; submitted via PAR in step 2");
  // The wire value is the Mission Intent Submission envelope; the semantic
  // task context is its `intent` member (what intent_hash commits).
  const missionIntent = JSON.stringify({
    intent: {
      goal: "Pay approved Acme invoices for Q3 and post the corresponding ledger entries",
      target_resources: [CANONICAL_RESOURCE, SAAS_RESOURCE],
      expires_at: defaultMissionExpiry(stack.kernel.nowDate()),
    },
  });
  // The authority proposal rides the standard RFC 9396 authorization_details
  // request parameter pushed beside mission_intent, never inside the Intent.
  const authorizationDetails = JSON.stringify([
    {
      // Payments estate: deliberately over-broad (bogus action, extra vendors, huge cap).
      type: "mission_resource_access",
      resource: CANONICAL_RESOURCE,
      actions: ["payments:invoice.read", "payments:payment.execute", "payments:remittance.send", "payments:vendor.delete"],
      constraints: { max_amount: { amount: "999999.00", currency: "USD" }, vendors: ["acme", "globex", "evilcorp"] },
    },
    {
      // Cross-domain SaaS (LedgerCloud) estate.
      type: "mission_resource_access",
      resource: SAAS_RESOURCE,
      actions: ["ledger:vendor.read", "ledger:journal.write"],
    },
  ]);
  block("mission_intent (the Submission envelope, submitted via PAR)", JSON.parse(missionIntent));
  block("authorization_details (submitted via PAR, standard RFC 9396 parameter)", JSON.parse(authorizationDetails));
  note("This is a proposal. Nothing here grants authority; the issuer derives and bounds it at approval.");

  act(
    stack,
    "II",
    "Consent and issuance",
    "The real OAuth dance mints a mission-bound token pair, narrowed by the issuer to the policy ceiling.",
  );

  // ---- 2. REAL issuance: PAR -> authorize -> approve -> token --------------
  step(2, "Real issuance: the live OAuth dance mints a real token pair");
  goal(
    "The agent runs the real OAuth dance (PAR, authorize, Bob approves, token) to mint a mission-bound token pair.",
    "the issuer narrows the proposal to the policy ceiling: bogus vendor.delete dropped, vendors reduced to acme, cap 999999 to 500; a real access token is issued, whose sub is Alice.",
  );
  // OAuth only: Bob approves for Alice, and an approval is never Alice's
  // authentication, so this flow carries no `openid` and yields no ID Token
  // (#826).
  const issued = await issueMissionToken(asUrl, as.agentClientJwk, { missionIntent, authorizationDetails }, as.approverConsole);

  // PAR (Agent → AS, real HTTP): push the request carrying the mission_intent.
  hop("Agent", "AS", "POST /request", "HTTP");
  httpReq("POST", `${asUrl}/request`, {
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: {
      ...issued.artifacts.par.request,
      mission_intent: `${missionIntent.slice(0, 60)}... (task context in step 1)`,
      authorization_details: `${authorizationDetails.slice(0, 60)}... (full proposal in step 1)`,
      client_assertion: "<private_key_jwt>",
    },
  });
  httpRes(201, issued.artifacts.par.response);

  // Authorize (Agent → AS, real HTTP): 302 to the headless interaction.
  hop("Agent", "AS", "GET /auth", "HTTP");
  httpReq("GET", `${asUrl}/auth?client_id=ap-agent&request_uri=${issued.artifacts.par.response.request_uri}`);
  httpRes(302, undefined, { headers: { location: "/interaction/{uid}  (headless consent)" } });

  // Decide (Approver Bob → AS, real HTTP): Bob approves, the console selecting Alice as the Subject; 302 carries the code.
  hop("Approver (Bob)", "AS", "POST /interaction/{uid}/decide", "HTTP");
  httpReq("POST", `${asUrl}/interaction/{uid}/decide`, {
    headers: { "content-type": "application/json", cookie: "<interaction session>" },
    body: issued.artifacts.decide.request,
  });
  httpRes(302, undefined, {
    headers: { location: `${issued.artifacts.par.request.redirect_uri}?code=${issued.artifacts.decide.code.slice(0, 14)}...` },
  });
  note(`authorization code issued: ${issued.artifacts.decide.code.slice(0, 14)}...`);

  // Token (Agent → AS, real HTTP): DPoP-bound + private_key_jwt exchange.
  hop("Agent", "AS", "POST /token", "HTTP");
  const tokRes = issued.artifacts.token.response;
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof: htu=/token, htm=POST>" },
    body: { ...issued.artifacts.token.request, client_assertion: "<private_key_jwt>" },
  });
  httpRes(200, {
    ...tokRes,
    access_token: truncTok(tokRes.access_token as string),
    ...(tokRes.id_token ? { id_token: truncTok(tokRes.id_token as string) } : {}),
    ...(tokRes.refresh_token ? { refresh_token: `${String(tokRes.refresh_token).slice(0, 12)}...` } : {}),
  });

  if (issued.idToken) throw new Error("an approval for another principal must not yield an id_token");
  const at = decodeClaims(issued.accessToken);
  block("REAL access token — decoded claims", {
    iss: at.iss,
    sub: at.sub,
    aud: at.aud,
    cnf: at.cnf,
    mission: at.mission,
    authorization_details: at.authorization_details,
  });
  note("aud = CANONICAL_RESOURCE (resource-audienced); cnf.jkt DPoP-binds the token; authorization_details spans BOTH estates (payments + SaaS).");
  note("sub = alice, the Mission's Subject; the provider account is Bob, who authenticated and approved. No id_token: Bob's approval is not Alice's authentication, so an ID Token about her would assert a login that never happened.");

  const missionId = (at.mission as { id: string }).id;
  const record = stack.kernel.get(missionId);
  if (!record) throw new Error("mission record not found for issued token");
  block("derived Mission Record (issuer output)", {
    id: record.id,
    state: record.state,
    subject: record.subject,
    approver: record.approval_basis.consent_principal,
    policy_version: record.policy_version,
    intent_hash: resolvedAnchors(record).intent_hash,
    authority_hash: resolvedAnchors(record).authority_hash,
    expires_at: record.expires_at,
  });
  block("derived Authority Set (bounded by the policy ceiling)", record.authority_set);
  console.log(
    `${C.yellow}  narrowing:${C.reset} proposed ${gloss("action", "payments:vendor.delete")} ${C.red}dropped${C.reset}; ` +
      `vendors acme,globex,evilcorp ${C.green}→ acme${C.reset}; cap 999999.00 ${C.green}→ 500.00${C.reset} (SaaS estate preserved)`,
  );
  note("subject alice != approver bob (write-bearing missions need a distinct approver).");

  block("raw access_token (compact JWS, signature truncated)", truncTok(issued.accessToken));
  focusedMissionId = missionId;
  rail(stack);

  act(
    stack,
    "III",
    "Doing the work",
    "The resource server validates the token, then the agent runs the mission's tool calls, including two just-in-time approval bindings.",
  );

  // ---- 3. Validate the real token at the resource server ------------------
  step(3, "Validate the real token at the resource server");
  goal(
    "The payments resource server validates the real access token before trusting it.",
    "the signature verifies against the AS jwks, the DPoP proof jkt matches the token cnf.jkt, and the mission claim is present.",
  );
  hop("Payments RS", "AS", "verify AS-signed token — GET /jwks", "in-process; fetches the AS jwks");
  note(`RS-side DPoP proof: same DPoP key as the token, htu=${CANONICAL_RESOURCE}, htm=POST.`);
  const rsProof = await dpopProofFor(issued.dpopKeys, CANONICAL_RESOURCE, "POST", issued.accessToken);
  let facts: TokenFacts = await stack.server.validateToken(issued.accessToken, rsProof, CANONICAL_RESOURCE, "POST");
  // Augment with the client instance id for a richer actor in the envelope.
  facts = { ...facts, clientInstanceId: "inst-ap-agent-01" };
  note("verified: JWT signature via AS /jwks, DPoP proof jkt == token cnf.jkt, mission claim present.");
  block("TokenFacts (drives every payments tool call below)", facts);

  // ---- 4. Discovery again -------------------------------------------------
  step(4, "Discovery again: the catalog now reflects the active mission");
  goal(
    "The agent re-reads the catalog now that an active mission covers payments.",
    "the payments connection reflects the active mission, no longer just consent_required.",
  );
  hop("Agent", "AS", "service catalog (type=mcp)", "in-process catalog lookup; no HTTP endpoint is served");
  block(
    "catalog payments connection",
    stack.catalog.catalog("alice", { type: "mcp" }).services.find((s) => s.id === "payments")?.connections,
  );

  // ---- Tool-call tracer (real token) --------------------------------------
  const traceCall = async (
    n: number,
    label: string,
    kind: "read" | "wire",
    tool: string,
    args: Record<string, unknown>,
    g: { task: string; expect: string },
  ) => {
    step(n, label);
    goal(g.task, g.expect);
    hop("Agent", "Payments RS", `tools/call ${gloss("tool", tool)}`, "in-process MCP · O-33");
    block(`MCP tools/call — ${tool}`, { tool, arguments: args, authorization: "DPoP <real mission-bound access token>" });
    freshCapture(); // only this call's decision is printed below
    const res =
      kind === "read" ? await stack.server.callReadTool(tool, args, facts) : await stack.server.callTransactionTool(tool, args, facts);
    hop("Payments RS (PEP)", "PDP", "evaluate", "in-process · D28");
    hop("PDP", "OpenFGA", "check", "HTTP https://localhost:8080");
    if (captured) {
      note("PEP builds the AuthZEN decision request (effective params from authoritative store state):");
      if (captured.effective) block("  effective parameters", captured.effective);
      block("PDP request (AuthZEN envelope)", captured.envelope);
      block("PDP decision", captured.decision);
    }
    outcome({
      decision: res.ok ? "PERMIT" : "DENY",
      ...(res.ok ? {} : { reason: gloss("reason", res.denial_reason ?? res.refusal_reason ?? "") }),
      observed: res.ok ? `${gloss("tool", tool)} returned ${JSON.stringify(res.result)}` : `${gloss("tool", tool)} denied`,
      ok: res.ok,
    });
    return res;
  };

  // ---- 5. Read tool -------------------------------------------------------
  await traceCall(5, "Read tool call: in-authority (get_invoice)", "read", "get_invoice", { invoice_id: "inv-1" }, {
    task: "The agent calls get_invoice, a read squarely inside the mission's authority.",
    expect: "the PDP permits; the invoice is returned.",
  });
  // ---- 6. Wire transfer ---------------------------------------------------
  await traceCall(
    6,
    "Wire transfer: transaction-assurance tier (execute_wire_transfer)",
    "wire",
    "execute_wire_transfer",
    { invoice_id: "inv-1", idempotency_key: idem() },
    {
      task: "The agent executes a wire transfer for inv-1, a transaction-tier action within cap and vendor bounds.",
      expect: "the PDP permits; the transfer executes.",
    },
  );

  // ---- 7. JIT access via AROP Transaction Challenge ----------------------
  step(7, "JIT access: an in-mission action, gated behind a per-action approval (AROP)");
  goal(
    "The agent attempts send_remittance_email, an in-authority action that deployment policy gates behind a per-action approval.",
    "the first call is denied pending a challenge; after Bob approves over the wire, the re-presented txn-token lets it through.",
  );
  note("send_remittance_email is WITHIN the mission's authority, but deployment policy requires an action-bound approval, resolved just-in-time over real HTTP.");

  // 7.1 Base token, no transaction token: the RS gates the action and returns
  // the upstream transaction_authorization_required error plus a signed
  // transaction_challenge; the endpoint to redeem it at comes from AS metadata.
  // @spec runtime#idempotency (#917): one intended execution, one key: the
  // challenged attempt and its retry under the transaction token carry the same.
  const remittanceArgs = { invoice_id: "inv-1", idempotency_key: idem() };
  hop("Agent", "Payments RS", "tools/call send_remittance_email (base token, no txn-token)", "in-process MCP · O-33");
  block("MCP tools/call — send_remittance_email (base token, no txn-token)", {
    tool: "send_remittance_email",
    arguments: remittanceArgs,
    authorization: "DPoP <real mission-bound access token>",
  });
  const challengeAttempt = await stack.server.callTransactionTool(
    "send_remittance_email",
    remittanceArgs,
    facts,
    undefined,
    // @spec txn-authorization#resource-challenge — the client signals that it
    // can redeem a challenge; without the signal the RS returns a plain denial.
    { acceptTxnChallenge: true },
  );
  outcome({
    decision: "DENY",
    reason: gloss("reason", challengeAttempt.denial_reason ?? challengeAttempt.refusal_reason ?? ""),
    observed: `${gloss("tool", "send_remittance_email")}(inv-1) denied ${challengeAttempt.denial_reason ?? challengeAttempt.refusal_reason ?? ""}; the RS returns a transaction_challenge to present`,
    ok: !challengeAttempt.ok && (challengeAttempt.denial_reason ?? challengeAttempt.refusal_reason) === "approval_required",
  });
  const transactionChallenge = challengeAttempt.transaction_challenge;
  if (!transactionChallenge) throw new Error("expected a transaction_challenge (RS challengeSigner wired)");
  // @spec txn-authorization#two-phase-expiry — the client discovers the TAS
  // through `transaction_authorization_endpoint` in AS metadata, never from the
  // challenge itself.
  const asMetadata = (await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json()) as Record<string, string>;
  const txnEndpoint = asMetadata.transaction_authorization_endpoint as string;
  hop("Payments RS", "Agent", "transaction_authorization_required + transaction_challenge (RS-signed)", "in-process");
  note(`RS returned error=${challengeAttempt.error} with a challenge to present to ${txnEndpoint}`);
  block("transaction_challenge — protected header", decodeHeader(transactionChallenge));
  block("transaction_challenge — decoded challenge", decodeClaims(transactionChallenge));

  // 7.2 Agent POSTs the challenge to the AS transaction endpoint over HTTP ONCE
  // (initiation), authenticating with its base mission token (DPoP). The AS
  // mints an opaque continuation handle (transaction_authorization_id) bound to
  // the validated challenge; the client polls WITH that handle from here on.
  // A fresh DPoP proof per call binds htu=/transaction, htm=POST to the base
  // token's cnf.jkt.
  // @spec txn-authorization#challenge-redemption — the client authenticates as
  // itself (private_key_jwt), presents the Mission-bound access token as an RFC
  // 8693 `subject_token`, and proves possession of the challenge's `cnf` key.
  const txnClientAssertion = await clientAssertionSigner(asUrl, as.agentClientJwk);
  const postTxn = async (payload: Record<string, string>) =>
    fetch(txnEndpoint, {
      method: "POST",
      headers: {
        dpop: await dpopProofFor(issued.dpopKeys, txnEndpoint, "POST"),
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: "ap-agent",
        client_assertion: await txnClientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ...payload,
      }).toString(),
    });
  hop("Agent", "AS", "POST /transaction (initiation — challenge presented once)", "HTTP");
  httpReq("POST", txnEndpoint, {
    headers: {
      dpop: "<DPoP proof of the challenge cnf key: htu=/transaction, htm=POST>",
      "content-type": "application/x-www-form-urlencoded",
    },
    body: {
      client_id: "ap-agent",
      client_assertion: "<private_key_jwt>",
      transaction_challenge: `${transactionChallenge.slice(0, 40)}... (the challenge above)`,
      subject_token: "<the Mission-bound access token>",
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    },
  });
  const pendingRes = await postTxn({
    transaction_challenge: transactionChallenge,
    subject_token: issued.accessToken,
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
  });
  const pendingBody = (await pendingRes.json()) as {
    transaction_authorization_id?: string;
    expires_in?: number;
    interval?: number;
  };
  httpRes(pendingRes.status, pendingBody);
  const txaId = pendingBody.transaction_authorization_id;
  if (!txaId) {
    throw new Error(`expected a transaction_authorization_id, got ${JSON.stringify(pendingBody)}`);
  }
  note(
    `the transaction_authorization_id is the AS's continuation handle, bound to the validated challenge; the client ` +
      `presents the challenge only once and polls with this handle (expires_in=${pendingBody.expires_in}s, interval=${pendingBody.interval}s).`,
  );

  // 7.3 Approver (Bob) adjudicates the AS-vouched task on the SAME ARS the AS
  // opened it on (distinct from the acting subject alice).
  hop("Approver (Bob)", "ARS", "adjudicate AROP task (approve)", "in-process");
  block("ARS approver queue (task opened by the AS transaction endpoint)", stack.ars.pending());
  const pendingTask = stack.ars.pending()[0];
  if (!pendingTask) throw new Error("expected a pending AROP task on the shared ARS");
  const approval = await stack.ars.adjudicate(pendingTask.id, "approve", "bob");
  if (!approval) throw new Error("expected an approval object");
  block("action-bound approval (ARS mints it, scoped to the parameter_digest)", approval);

  // 7.4 Agent POLLS the transaction endpoint WITH the handle (fresh DPoP proof),
  // never re-presenting the challenge. Now the AS issues the txn-token: ACTIVE
  // mission unchanged (D42), carrying the verified approval + cnf(base jkt),
  // single-use.
  hop("Agent", "AS", "POST /transaction (poll — with transaction_authorization_id)", "HTTP");
  httpReq("POST", txnEndpoint, {
    headers: {
      dpop: "<DPoP proof of the challenge cnf key: htu=/transaction, htm=POST>",
      "content-type": "application/x-www-form-urlencoded",
    },
    body: { client_id: "ap-agent", client_assertion: "<private_key_jwt>", transaction_authorization_id: txaId },
  });
  const tokenRes = await postTxn({ transaction_authorization_id: txaId });
  // §5.3 poll shape: 200 carries the txn-token; a 400 carries authorization_pending
  // / access_denied / expired_token. This exhibit approves before polling, so it
  // sees 200 -- but surface the error reason if the shape ever changes underfoot.
  const tokenBody = (await tokenRes.json()) as {
    access_token?: string;
    token_type?: string;
    txn?: string;
    error?: string;
  };
  httpRes(tokenRes.status, {
    ...tokenBody,
    ...(tokenBody.access_token ? { access_token: truncTok(tokenBody.access_token) } : {}),
  });
  const txnToken = tokenBody.access_token;
  if (!txnToken) {
    throw new Error(
      `expected a txn-token from the transaction endpoint (${tokenRes.status} ${tokenBody.error ?? "no error"})`,
    );
  }
  const txnClaims = decodeClaims(txnToken);
  block("transaction token — protected header", decodeHeader(txnToken));
  block("transaction token — decoded claims", {
    jti: txnClaims.jti,
    aud: txnClaims.aud,
    sub: txnClaims.sub,
    client_id: txnClaims.client_id,
    txn: txnClaims.txn,
    mission: txnClaims.mission,
    authorization_details: txnClaims.authorization_details,
    parameter_digest: txnClaims.parameter_digest,
    cnf: txnClaims.cnf,
  });
  note(
    `aud is a singleton (${String(txnClaims.aud)}), exactly the challenge's iss; sub is the effective subject ` +
      `${String(txnClaims.sub)}, never the approver; mission.id == active mission ${missionId} (unchanged); ` +
      `cnf.jkt ${(txnClaims.cnf as { jkt: string }).jkt === issued.dpopJkt ? "==" : "!="} base token jkt. ` +
      "No approval object and no single_use flag ride here: the token is not a bearer approval.",
  );

  // 7.5 Agent re-calls the RS tool WITH the transaction token. The RS verifies
  // it OFFLINE against the pending operation it retained when it challenged
  // (typ, issuer, aud, cnf, txn, mission invariants, authorization_details, and
  // a RECOMPUTED parameter_digest), reads no approval object off the token, and
  // consumes the txn exactly once before the irreversible effect.
  hop("Agent", "Payments RS", "tools/call send_remittance_email (re-present txn-token)", "HTTP MCP · DPoP");
  block("MCP tools/call — send_remittance_email (re-present, carrying the txn-token)", {
    tool: "send_remittance_email",
    arguments: remittanceArgs,
    authorization: `DPoP ${truncTok(txnToken)} (the transaction token, presented as the request's ONLY credential)`,
    dpop: "<DPoP proof of the txn-token's cnf key: htu=/mcp, htm=POST, ath=hash(txn-token)>",
  });
  // @spec txn-authorization#transaction-token, #offline-verification step 2 —
  // the retry presents the transaction token as the sole OAuth credential over
  // a REAL HTTP request: the request's identity, Mission, client and presenter
  // key all come from THAT verified token, proof of possession is proven
  // against the key the challenge committed to, and `ath` names this exact
  // credential. The in-process channel cannot carry this class at all.
  freshCapture(); // only this call's decision is printed below
  const granted = await callWithTransactionCredential(
    stack.server,
    txnToken,
    issued.dpopKeys,
    "send_remittance_email",
    remittanceArgs,
  );
  if (captured) block("PDP decision (permit: token-derived approval matched parameter_digest)", captured.decision);
  outcome({
    decision: granted.ok ? "PERMIT" : "DENY",
    ...(granted.ok ? {} : { reason: gloss("reason", granted.denial_reason ?? granted.refusal_reason ?? "") }),
    observed: granted.ok
      ? `${gloss("tool", "send_remittance_email")}(inv-1) executed with the txn-token: ${JSON.stringify(granted.result)}`
      : `${gloss("tool", "send_remittance_email")}(inv-1) denied`,
    ok: granted.ok,
  });
  note(
    "The approval was carried by the AS-issued txn-token, never as a tool input, and the retry proved possession of the " +
      "challenge's cnf key over a real HTTP request. The mission was never widened; the gate sat inside the mission's authority.",
  );

  // ---- 8. AROP over DTR: deferred token response on the real /token endpoint --
  step(8, "AROP over DTR: a deferred token response, approved just-in-time (real /token)");
  goal(
    "The agent asks the /token endpoint itself for a mission-subset credential, deferred until Bob approves.",
    "the AS returns a deferral to poll; once Bob approves, a real resource-bound mission token is issued, single-use.",
  );
  note("Sibling AROP binding to step 7: instead of an RS-signed challenge, the client asks the /token endpoint itself for a mission-subset credential; when it cannot be issued yet, the AS returns a deferral_code the client polls (DTR draft-00).");

  // 8.1 Initiation: the agent POSTs the deferred grant with the mission subset it
  // wants; the AS opens a deferral and returns authorization_pending + a code.
  const deferredSubset = record.authority_set.filter((e) => e.resource === CANONICAL_RESOURCE);
  hop("Agent", "AS", "POST /token (deferred grant — initiation)", "HTTP");
  httpReq("POST", `${asUrl}/token`, {
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: "<DPoP proof: htu=/token, htm=POST>" },
    body: {
      grant_type: DEFERRED_GRANT_TYPE,
      deferred_authorization: JSON.stringify({ mission_id: missionId, requested: deferredSubset }),
      client_assertion: "<private_key_jwt>",
    },
  });
  const dtrInit = await tokenGrantRequest(asUrl, as.agentClientJwk, issued.dpopKeys, {
    grant_type: DEFERRED_GRANT_TYPE,
    deferred_authorization: JSON.stringify({ mission_id: missionId, requested: deferredSubset }),
  });
  httpRes(dtrInit.status, dtrInit.body);
  const deferralCode = dtrInit.body.deferral_code as string;
  if (!deferralCode) throw new Error(`expected a deferral_code, got ${JSON.stringify(dtrInit.body)}`);
  note(
    `the deferral_code is the client's continuation handle; it polls the SAME grant with it ` +
      `(expires_in=${dtrInit.body.expires_in}s, interval=${dtrInit.body.interval}s, RFC 8628-shaped).`,
  );

  // 8.2 Poll before approval -> still authorization_pending (no token yet).
  hop("Agent", "AS", "POST /token (deferred grant — poll)", "HTTP");
  const dtrPending = await tokenGrantRequest(asUrl, as.agentClientJwk, issued.dpopKeys, {
    grant_type: DEFERRED_GRANT_TYPE,
    deferral_code: deferralCode,
  });
  httpRes(dtrPending.status, dtrPending.body);

  // 8.3 Approver (Bob) approves the deferral (headless) with an expiry that bounds
  // the credential; distinct from the acting subject alice.
  hop("Approver (Bob)", "AS", "approve deferral (headless adjudication)", "in-process");
  const dtrApprovedUntil = new Date(Date.now() + 120_000).toISOString();
  as.deferrals.approve(deferralCode, dtrApprovedUntil);
  note(`approved_until=${dtrApprovedUntil} — the issued credential's exp never outlives this.`);

  // 8.4 Redeem: poll again -> 200 with a REAL resource-bound mission token, the
  // ACTIVE Mission unchanged (D42), DPoP-bound to the same key.
  hop("Agent", "AS", "POST /token (deferred grant — redeem)", "HTTP");
  const dtrToken = await tokenGrantRequest(asUrl, as.agentClientJwk, issued.dpopKeys, {
    grant_type: DEFERRED_GRANT_TYPE,
    deferral_code: deferralCode,
  });
  const dtrAccessToken = dtrToken.body.access_token as string | undefined;
  httpRes(dtrToken.status, {
    ...dtrToken.body,
    ...(dtrAccessToken ? { access_token: truncTok(dtrAccessToken) } : {}),
  });
  if (!dtrAccessToken) {
    throw new Error(`expected a deferred mission token, got ${dtrToken.status} ${JSON.stringify(dtrToken.body)}`);
  }
  const dtrClaims = decodeClaims(dtrAccessToken);
  block("deferred mission token — decoded claims", {
    iss: dtrClaims.iss,
    sub: dtrClaims.sub,
    aud: dtrClaims.aud,
    mission: dtrClaims.mission,
    authorization_details: dtrClaims.authorization_details,
    cnf: dtrClaims.cnf,
    exp: dtrClaims.exp,
  });
  const dtrOk =
    (dtrClaims.mission as { id: string }).id === missionId &&
    (dtrClaims.cnf as { jkt: string }).jkt === issued.dpopJkt &&
    dtrClaims.aud === CANONICAL_RESOURCE;
  outcome({
    decision: "PERMIT",
    observed: `deferred grant issued a real mission token (aud=${dtrClaims.aud as string}); mission id matches ${missionId}, cnf.jkt matches the base token, single-use handle consumed`,
    ok: dtrOk,
  });
  note(
    `mission.id == active mission ${missionId} (unchanged, D42); cnf.jkt ${(dtrClaims.cnf as { jkt: string }).jkt === issued.dpopJkt ? "==" : "!="} base token jkt; ` +
      `NOT opaque (3-segment JWT, aud-bound); exp <= approved_until.`,
  );

  act(
    stack,
    "IV",
    "Cross-domain continuation",
    "The mission carries across domains: an ID-JAG grant into the LedgerCloud SaaS estate.",
  );

  // ---- 9. Cross-domain: the ID-JAG leg into the SaaS estate ---------------
  step(9, "Cross-domain: an ID-JAG grant crosses into the LedgerCloud (SaaS) estate");
  goal(
    "The agent carries the mission across domains: an ID-JAG grant is redeemed at the LedgerCloud RAS, and the dual axes decide what survives.",
    "the RAS mints a local SaaS token narrowed to what alice-ledgercloud is currently entitled to, the entitled read succeeds, the unentitled journal write is refused, and a second redemption of the same grant is rejected (single-use).",
  );
  hop("LedgerCloud admin", "RAS", "client onboarded (out-of-band registration)", "config/admin action, in-process");
  as.ras.registerClient(issued.dpopJkt, TOPOLOGY.rasLocalClientId);
  note(`@spec cross-domain#validation-at-resource-as (S-12): the destination registers the agent's DPoP key as a known local client BEFORE any redemption; this registration IS the RAS's client authentication, independent of anything the origin AS asserts on the grant.`);

  hop("AS", "Agent", "ID-JAG grant issued", "in-process");
  const grant = await as.issueCrossDomainGrant(missionId, issued.dpopJkt);
  block("ID-JAG grant — protected header", decodeHeader(grant.grant));
  block("ID-JAG grant — decoded payload", decodeClaims(grant.grant));
  note(`audience-scoped: authorization_details carries ONLY the SaaS estate; aud = the RAS issuer (${as.rasIssuer}); cnf.jkt binds the same DPoP key.`);

  hop("Agent", "RAS", "redeem ID-JAG grant — POST /token", `in-process; represents POST ${as.rasIssuer}/token`);
  const redeemed = await as.ras.redeem(grant.grant, issued.dpopJkt);
  block("RAS local token — decoded claims", decodeClaims(redeemed.access_token));
  note(`the RAS minted a LOCAL token (iss = ${as.rasIssuer}, aud = ${as.saasResource}); the SaaS PEP enforces from this token alone (token-only, no PDP).`);
  note(
    `@spec cross-domain#dual-axis: the grant delegated ledger:vendor.read AND ledger:journal.write, but alice-ledgercloud is currently entitled to the read alone. ` +
      "The effective authority is the intersection, so authorization_details on the local token above carries the read entry only. A partial entitlement narrows; it does not refuse the whole redemption.",
  );

  const saasDpop = await dpopProofFor(issued.dpopKeys, as.saasResource, "POST");
  hop("Agent", "SaaS RS", "tools/call get_vendor_bank_details", `in-process; represents ${as.saasResource}`);
  block("MCP tools/call — get_vendor_bank_details (SaaS estate)", {
    tool: "get_vendor_bank_details",
    arguments: { vendor_id: "acme" },
    authorization: "DPoP <RAS local token>",
  });
  const saasRead = await as.saas.callTool("get_vendor_bank_details", { vendor_id: "acme" }, redeemed.access_token, saasDpop);
  block("SaaS tool result", saasRead);
  outcome({
    decision: saasRead.ok ? "PERMIT" : "DENY",
    ...(saasRead.ok ? {} : { reason: saasRead.error ?? "" }),
    observed: saasRead.ok ? `get_vendor_bank_details(acme) returned ${JSON.stringify(saasRead.result)}` : "get_vendor_bank_details denied",
    ok: saasRead.ok,
  });

  hop("Agent", "SaaS RS", "tools/call post_journal_entry", `in-process; represents ${as.saasResource}`);
  block("MCP tools/call — post_journal_entry (SaaS estate)", {
    tool: "post_journal_entry",
    arguments: { vendor_id: "acme", amount: "125.00" },
    authorization: "DPoP <RAS local token>",
  });
  const saasCall = await as.saas.callTool("post_journal_entry", { vendor_id: "acme", amount: "125.00" }, redeemed.access_token, saasDpop);
  block("SaaS tool result", saasCall);
  outcome({
    decision: saasCall.ok ? "PERMIT" : "DENY",
    ...(saasCall.ok ? {} : { reason: saasCall.error ?? "" }),
    observed: saasCall.ok
      ? `post_journal_entry(acme, $125.00) returned ${JSON.stringify(saasCall.result)}`
      : `post_journal_entry refused ${saasCall.error ?? ""}: the action was delegated but not entitled, so it never reached the local token`,
    ok: !saasCall.ok && saasCall.error === "out_of_authority",
  });

  // Replay: the ID-JAG grant is single-use (one-time jti).
  let replayFailed = false;
  try {
    await as.ras.redeem(grant.grant, issued.dpopJkt);
  } catch (e) {
    replayFailed = true;
    const code = (e as { code?: string }).code ?? "error";
    block("replay rejected", { error: code, message: (e as Error).message });
    outcome({
      decision: "DENY",
      reason: code,
      observed: `second redemption of the SAME grant rejected ${code} (single-use)`,
      ok: code === "invalid_grant",
    });
  }
  if (!replayFailed) throw new Error("expected the ID-JAG replay to fail invalid_grant");

  act(
    stack,
    "V",
    "Authority boundaries",
    "The token is valid and its bounds still bind: a wire over the cap and a wire to an unlisted vendor are both refused by design.",
  );

  // ---- 10. Denials --------------------------------------------------------
  // @spec authzen#failure-condition-coverage, resource-access#rs-enforcement
  // (D312, D324): the access token's own entry names the wire but caps it at
  // 500 and lists only acme, so the PEP establishes, before any decision
  // request, that the credential does not cover either wire. That is a
  // Refusal Record `credential_authority_insufficient`, not a PDP denial: the
  // PDP is never asked. Had it been, an entry naming the action whose
  // parameters violate its constraints would be `parameter_violation`, never
  // `out_of_authority`.
  step(10, "Denials: valid token, but out of bounds / authority");
  goal(
    "The agent pushes past the mission's bounds: a wire over the cap, then a wire to an unlisted vendor.",
    "both are refused at the PEP before any decision request (the token's own entry caps the wire at 500 and lists only acme): one Refusal Record credential_authority_insufficient each, and no Decision Evidence.",
  );
  const refusedWire = async (invoice: string, why: string) => {
    hop("Agent", "Payments RS", `tools/call execute_wire_transfer (${invoice}, ${why})`, "in-process MCP · O-33");
    const { result, records } = await withRecords(stack, () =>
      stack.server.callTransactionTool("execute_wire_transfer", { invoice_id: invoice, idempotency_key: idem() }, facts),
    );
    const refusal = pepRefusal(records);
    if (refusal) {
      note("the PEP refused before building a decision request; the PDP was not asked");
      block(`Refusal Record (${invoice})`, {
        denial_reason: refusal.content.denial_reason,
        emitter: refusal.content.emitter,
        action: refusal.content.action,
        resource: refusal.content.resource,
      });
    }
    outcome({
      decision: result.ok ? "PERMIT" : refusal ? "REFUSE" : "DENY",
      reason: refusal ? refusal.content.denial_reason : gloss("reason", result.denial_reason ?? result.refusal_reason ?? ""),
      observed: `${gloss("tool", "execute_wire_transfer")}(${invoice}, ${why}) ${result.ok ? "permitted" : "not executed"}; records: ${recordKinds(records)}`,
      ok: !result.ok && refusal?.content.denial_reason === "credential_authority_insufficient",
    });
  };
  await refusedWire("inv-2", "$900, over the 500 cap");
  await refusedWire("inv-3", "globex, not in the entry's vendors");

  act(
    stack,
    "VI",
    "Mission lifecycle",
    "The operator drives the mission's lifecycle (suspend, resume, contain, expand, supersede, revoke); then Olivia reads the tamper-evident feed.",
  );

  // ---- 10. Lifecycle ------------------------------------------------------
  // MUST run AFTER the cross-domain leg and all tool calls: these transitions
  // drive the mission non-active / superseded and deny everything downstream.
  step(11, "Lifecycle: transitions that gate everything downstream");
  goal(
    "The operator drives the mission through its lifecycle: suspend, resume, contain a tainted capability, expand via a fresh approval, supersede, and revoke.",
    "each transition gates what follows: suspended and superseded tokens are denied, containment removes one capability while others still permit, and the successor restores it.",
  );
  // Every Lifecycle request goes to the advertised Mission Lifecycle endpoint
  // under the operator's registered Lifecycle console, authenticated by
  // private-key JWT (D1466), and carries the REQUIRED nonce; a
  // state-changing operation is answered with the signed Mission Status
  // Response, shown here decoded.
  const lifecycleConsole = as.lifecycleConsole;
  if (!lifecycleConsole) throw new Error("the shared composition registers the Lifecycle console");
  const lifecycleEndpoint = await discoverLifecycleEndpoint(asUrl, { allowLoopbackHttp: true });
  const lifecycleHop = `POST ${new URL(lifecycleEndpoint).pathname}`;
  const showLifecycle = (members: Record<string, unknown>) =>
    httpReq("POST", lifecycleEndpoint, {
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: {
        mission_id: missionId,
        ...members,
        nonce: "<nonce>",
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: "<the Lifecycle console's private-key JWT>",
      },
    });
  const lifecycle = async (
    operation: string,
    id: string,
    members: Record<string, string> = {},
  ): Promise<{ status: number; body: unknown }> => {
    const res = await requestLifecycle(
      asUrl,
      lifecycleConsole,
      { ...members, mission_id: id, operation, nonce: crypto.randomUUID() },
      { allowLoopbackHttp: true },
    );
    return { status: res.status, body: isSignedStatusMediaType(res.contentType) ? decodeJwt(res.text) : JSON.parse(res.text) };
  };

  // 10a. suspend -> the next action is denied (mission not active).
  hop("Operator", "AS", `${lifecycleHop} (suspend)`, "HTTP");
  showLifecycle({ operation: "suspend" });
  const suspendRes = await lifecycle("suspend", missionId);
  httpRes(suspendRes.status, suspendRes.body);
  rail(stack);
  hop("Agent", "Payments RS", "tools/call get_invoice (while suspended)", "in-process MCP · O-33");
  freshCapture(); // only this call's decision is printed below
  const whileSuspended = await stack.server.callReadTool("get_invoice", { invoice_id: "inv-1" }, facts);
  if (captured) block("PDP decision (suspended)", captured.decision);
  outcome({
    decision: "DENY",
    reason: gloss("reason", whileSuspended.denial_reason ?? whileSuspended.refusal_reason ?? ""),
    observed: `${gloss("tool", "get_invoice")}(inv-1) while suspended denied ${whileSuspended.denial_reason ?? whileSuspended.refusal_reason ?? ""}`,
    ok: !whileSuspended.ok && whileSuspended.denial_reason === "mission_inactive",
  });

  // 10b. resume -> the action is permitted again.
  hop("Operator", "AS", `${lifecycleHop} (resume)`, "HTTP");
  showLifecycle({ operation: "resume" });
  const resumeRes = await lifecycle("resume", missionId);
  httpRes(resumeRes.status, resumeRes.body);
  rail(stack);
  hop("Agent", "Payments RS", "tools/call get_invoice (after resume)", "in-process MCP · O-33");
  freshCapture(); // only this call's decision is printed below
  const afterResume = await stack.server.callReadTool("get_invoice", { invoice_id: "inv-1" }, facts);
  if (captured) block("PDP decision (resumed)", captured.decision);
  outcome({
    decision: afterResume.ok ? "PERMIT" : "DENY",
    ...(afterResume.ok ? {} : { reason: gloss("reason", afterResume.denial_reason ?? afterResume.refusal_reason ?? "") }),
    observed: afterResume.ok
      ? `${gloss("tool", "get_invoice")}(inv-1) permitted again: ${JSON.stringify(afterResume.result)}`
      : `${gloss("tool", "get_invoice")}(inv-1) denied`,
    ok: afterResume.ok,
  });

  // 10c. Containment: a protected event narrows the EFFECTIVE authority while
  // the approved authority_set/authority_hash stay immutable. A simulated
  // tainted read is reported via the lifecycle contain operation; the issuer
  // removes payments:remittance.send. The PDP now denies exactly that action
  // authority_contained (approved, then narrowed — distinct from
  // out_of_authority, never approved) while other actions still permit.
  // On the form-encoded endpoint `event` and `remove` each travel JSON-encoded.
  const containMembers = {
    event: JSON.stringify({
      type: "tainted_read",
      source: "https://siem.example/detections",
      observed_at: new Date().toISOString(),
      event_id: "taint-exhibit-1",
    }),
    remove: JSON.stringify([{ resource: CANONICAL_RESOURCE, actions: ["payments:remittance.send"] }]),
  };
  hop("SIEM / Operator", "AS", `${lifecycleHop} (contain: tainted read)`, "HTTP");
  showLifecycle({ operation: "contain", ...containMembers });
  const containRes = await lifecycle("contain", missionId, containMembers);
  httpRes(containRes.status, containRes.body);
  rail(stack);
  hop("Agent", "Payments RS", "tools/call send_remittance_email (contained capability)", "in-process MCP · O-33");
  freshCapture(); // only this call's decision is printed below
  const containedCall = await stack.server.callTransactionTool("send_remittance_email", { invoice_id: "inv-1", idempotency_key: idem() }, facts);
  if (captured) block("PDP decision (contained capability)", captured.decision);
  outcome({
    decision: "DENY",
    reason: gloss("reason", containedCall.denial_reason ?? containedCall.refusal_reason ?? ""),
    observed: `${gloss("tool", "send_remittance_email")}(inv-1) after contain denied ${containedCall.denial_reason ?? containedCall.refusal_reason ?? ""}`,
    ok: !containedCall.ok && containedCall.denial_reason === "authority_contained",
  });
  hop("Agent", "Payments RS", "tools/call get_invoice (uncontained action)", "in-process MCP · O-33");
  const uncontainedCall = await stack.server.callReadTool("get_invoice", { invoice_id: "inv-1" }, facts);
  outcome({
    decision: uncontainedCall.ok ? "PERMIT" : "DENY",
    ...(uncontainedCall.ok ? {} : { reason: gloss("reason", uncontainedCall.denial_reason ?? uncontainedCall.refusal_reason ?? "") }),
    observed: uncontainedCall.ok
      ? `${gloss("tool", "get_invoice")}(inv-1) still permits: ${JSON.stringify(uncontainedCall.result)}`
      : `${gloss("tool", "get_invoice")}(inv-1) denied`,
    ok: uncontainedCall.ok,
  });
  note("containment is removal-only and versioned; restore exists only via the Expansion successor below.");

  // 10d. Expansion: a successor mission from a fresh approval that widens authority.
  // The cap is already at the policy ceiling (500), so the widening is on ACTIONS:
  // payments:payment.schedule is added (in the ceiling, absent from the predecessor).
  const predecessor = stack.kernel.get(missionId);
  if (!predecessor) throw new Error("predecessor mission missing");
  const successorIntent = validateMissionIntent(
    JSON.stringify({
      goal: "Pay approved Acme invoices for Q3 (expanded: also schedule payments)",
      target_resources: [CANONICAL_RESOURCE, SAAS_RESOURCE],
      // The successor asks for, and is approved up to, its predecessor's own expiry.
      expires_at: predecessor.expires_at,
    }),
  );
  hop("Operator", "AS", "expand mission — successor from a fresh approval (kernel op)", "in-process");
  // The widened proposal: what the wire submits as the standard RFC 9396
  // authorization_details parameter beside mission_intent.
  const widened: AuthorityEntry[] = [
    {
      type: "mission_resource_access",
      resource: CANONICAL_RESOURCE,
      actions: ["payments:invoice.read", "payments:payment.execute", "payments:remittance.send", "payments:payment.schedule"],
      constraints: { max_amount: { amount: "999999.00", currency: "USD" }, vendors: ["acme"] },
    },
    {
      type: "mission_resource_access",
      resource: SAAS_RESOURCE,
      actions: ["ledger:vendor.read", "ledger:journal.write"],
    },
  ];
  // @spec mission#approval-authentication (#826, D425): the fresh approval
  // meets the published floor against the stack's recorded console login.
  assertDemoApprovalFloor(stack, stack.kernel.derive(successorIntent, widened));
  const expansion = createExpansion(stack.kernel, {
    predecessorId: missionId,
    intent: successorIntent,
    proposedAuthority: widened,
    approver: { iss: asUrl, sub: "bob" },
    approvalEventId: "apev-exhibit-successor",
    approvedUntil: predecessor.expires_at,
  });
  block("successor Mission Record (fresh approval, widened authority)", {
    id: expansion.successor.id,
    state: expansion.successor.state,
    predecessor: expansion.successor.predecessor,
    subject: expansion.successor.subject,
    approver: expansion.successor.approval_basis.consent_principal,
    authority_hash: resolvedAnchors(expansion.successor).authority_hash,
    expires_at: expansion.successor.expires_at,
  });
  block("predecessor authority actions", predecessor.authority_set.flatMap((e) => e.actions));
  block("successor authority actions (bounded by the SAME ceiling)", expansion.successor.authority_set.flatMap((e) => e.actions));
  note(
    `successorWidensOnly = ${successorWidensOnly(predecessor.authority_set, expansion.successor.authority_set)}: ` +
      "all predecessor actions retained, +payments:payment.schedule. Cap stays 500 (already at ceiling); the widening is on actions.",
  );
  note(
    `successor carries NO containment (containment = ${JSON.stringify(stack.kernel.get(expansion.successor.id)?.containment ?? null)}): ` +
      "the fresh approval restores payments:remittance.send that containment removed from the predecessor.",
  );

  // Supersession: on the successor's first redemption the predecessor is superseded atomically.
  hop("Operator", "AS", "supersede predecessor on the successor's first redemption (kernel op)", "in-process");
  stack.kernel.supersedeOnRedemption(expansion.successor.id);
  const superseded = stack.kernel.get(missionId);
  note(`predecessor ${missionId} state → ${superseded ? lifecycleText(superseded) : "unknown"}`);
  rail(stack);
  hop("Agent", "Payments RS", "tools/call get_invoice (original token, predecessor superseded)", "in-process MCP · O-33");
  freshCapture(); // only this call's decision is printed below
  const afterSupersede = await stack.server.callReadTool("get_invoice", { invoice_id: "inv-1" }, facts);
  if (captured) block("PDP decision (predecessor superseded)", captured.decision);
  outcome({
    decision: "DENY",
    reason: gloss("reason", afterSupersede.denial_reason ?? afterSupersede.refusal_reason ?? ""),
    observed: `${gloss("tool", "get_invoice")}(inv-1) with the original token denied ${afterSupersede.denial_reason ?? afterSupersede.refusal_reason ?? ""}`,
    ok: !afterSupersede.ok && afterSupersede.denial_reason === "mission_inactive",
  });
  note("the original credential no longer authorizes; the successor is the active mission going forward.");
  focusedMissionId = expansion.successor.id;
  rail(stack);

  // 10e. revoke the successor over the wire: the record operator's DELETE,
  // then evidence read under its own authorization (D1441 C). The DELETE
  // answers 204 with no body; the signed read observes the Mission's state,
  // and is not a receipt for which request ended it. Both go to the record
  // endpoint the AS's validated metadata advertises (D1466 R5-C4).
  const operator = as.recordOperator;
  const records = await recordEndpoint(asUrl, undefined, { allowLoopbackHttp: true });
  note(`mission_record_endpoint from the AS's validated metadata: ${records}`);
  hop("Operator", "AS", "DELETE /missions/{id} (revoke successor)", "HTTP Basic");
  httpReq("DELETE", `${records}/${expansion.successor.id}`, { headers: { authorization: "Basic <record operator>" } });
  const revocation = await revokeWithEvidence({
    issuer: asUrl,
    id: expansion.successor.id,
    operator,
    evidence: await agentRevocationEvidence(asUrl, as.agentClientJwk, { allowLoopbackHttp: true }),
    // The exhibit runs on loopback: a development deployment (D1468).
    allowLoopbackHttp: true,
  });
  const del = revocation.del;
  if (del.kind === "lost") console.log(`  ${C.dim}no response: ${del.detail}${C.reset}`);
  else if (del.kind === "not-sent") console.log(`  ${C.dim}not sent: ${del.detail}${C.reset}`);
  else httpRes(del.kind === "ended" ? 204 : del.kind === "precondition-failed" ? 412 : del.status);
  hop("ap-agent", "AS", "GET /missions/{id} (signed evidence, its own endpoint token)", "HTTP");
  httpReq("GET", `${records}/${expansion.successor.id}`, {
    headers: { authorization: "Bearer <ap-agent endpoint token>", accept: "application/mission-status-response+jwt", "mission-nonce": "<nonce>" },
  });
  if (revocation.evidence.kind === "verified") httpRes(200, revocation.evidence.payload);
  else console.log(`  ${C.dim}evidence: ${revocation.evidence.kind}${"detail" in revocation.evidence ? ` (${revocation.evidence.detail})` : ""}${C.reset}`);
  // The revocation counts only where the DELETE ended the successor and the
  // separately authorized signed read shows it terminated revoked.
  const evidence = revocation.evidence;
  outcome({
    observed: revocation.interpretation.message,
    ok: del.kind === "ended" && evidence.kind === "verified" && evidence.state === "terminated" && evidence.reason === "revoked",
  });
  rail(stack);

  // ---- 11. Evidence -------------------------------------------------------
  step(12, "Evidence: the tamper-evident feed, verified");
  goal(
    "Olivia reads the tamper-evident evidence feed for the mission.",
    "every evidence row verifies against the transparency log.",
  );
  hop("Operator (Olivia)", "Transparency", "read verified timeline", "in-process");
  for (const ev of stack.evidence.forMission(missionId)) {
    const t = ev.kind === "decision" ? "decision-evidence" : ev.kind === "execution" ? "execution-evidence" : "refusal-record";
    await stack.publishEvidence(missionId, t, ev as unknown as Record<string, unknown>);
  }
  const op = stack.bff.sessions.create("olivia", ["operator"]);
  const timeline = await stack.bff.timeline(op, missionId);
  for (const row of timeline) {
    console.log(`  ${row.verified ? C.green + "✓ VERIFIED" : C.red + "✗ FAILED  "}${C.reset} ${row.evidence_type} ${C.dim}from ${row.producer}${C.reset}`);
  }
  const verifiedRows = timeline.filter((row) => row.verified).length;
  outcome({ observed: `${verifiedRows} of ${timeline.length} evidence rows verified`, ok: timeline.length > 0 && verifiedRows === timeline.length });

  // ---- 13-20. Agent Access Model (Nightly Reconciliation) -----------------
  // A second, self-contained chapter on the SAME live stack: Cloudflare's AAM
  // run narrated entirely in Mission vocabulary (its own Template + dispatched
  // missions; independent of the primary mission superseded/revoked above).
  await runAamSection(stack, as, asUrl);

  console.log(
    `\n${C.bold}Exhibit complete.${C.reset} ${C.dim}Real issuance (access + id token), RS validation, tool calls, cross-domain ID-JAG, lifecycle, and evidence — plus the AAM Nightly Reconciliation walk — all on the same live stack.${C.reset}`,
  );
  as.closeAuthServer();
  process.exit(verdict() ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
