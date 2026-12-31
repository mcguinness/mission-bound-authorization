/**
 * @spec D35 (console BFF), D32 (feed-driven evidence timeline),
 * mission-management (fleet surfaces), status#legal-transitions (lifecycle)
 *
 * The persona backend-for-frontend. The three SPAs (approver, operator,
 * agent-console) are thin views over these methods; this layer holds the
 * sessions, the role checks, and the downstream-service credentials, and
 * assembles the persona surfaces. Its methods are what the M11 headless tests
 * exercise in place of driving a browser.
 */

import type { AccessRequestService } from "@mission/access-request";
import type { ContainmentEvidence, MissionKernel, MissionRecord, Termination } from "@mission/authorization-server";
import type { Evidence, IngestionEvidence } from "@mission/mcp-payments";
import {
  type SignedStatement,
  type TransparencyService,
  verifyTransparentStatement,
} from "@mission/transparency";
import type { JWK } from "jose";
import {
  type ActivityEntry,
  type ActivityRun,
  activityByTrace,
  buildActivityLog,
  type MissionLineage,
} from "./activity-log.js";
import { requireRole, type Session, SessionStore } from "./sessions.js";

export { SessionStore, requireRole, AuthzError, type Session, type Role } from "./sessions.js";
export {
  type ActivityEntry,
  type ActivityKind,
  type ActivityLogInput,
  type ActivityRun,
  activityByTrace,
  buildActivityLog,
  type MissionLineage,
} from "./activity-log.js";

/** A read accessor over an enforcement-point EvidenceStore (D32: producers
 * retain their own; the Activity Log only READS). `EvidenceStore` satisfies it. */
export interface EvidenceReader {
  all(): readonly Evidence[];
}

/** A read accessor over the issuer-side store (ingestion + Containment
 * Evidence). `IssuerEvidenceStore` satisfies it. */
export interface IssuerEvidenceReader {
  ingestionRecords(): readonly IngestionEvidence[];
  containmentRecords(): readonly ContainmentEvidence[];
}

/** @spec activity-log — the injected producer read sources for the joined
 * Activity Log. Additive and OPTIONAL: absent on the surfaces that retain no
 * evidence (the no-auth-server demo path has no issuer store). No store moves;
 * each producer keeps writing its own (D32). */
export interface ActivityDeps {
  /** Enforcement-point readers (the PEP store, the egress gate store, ...). */
  evidence: readonly EvidenceReader[];
  /** Issuer-side reader; absent on the no-auth-server path. */
  issuerEvidence?: IssuerEvidenceReader;
}

/** The operator lifecycle operations the console offers. */
export const CONSOLE_LIFECYCLE_OPERATIONS = ["revoke", "suspend", "resume", "complete"] as const;
export type ConsoleLifecycleOperation = (typeof CONSOLE_LIFECYCLE_OPERATIONS)[number];

/** One operator lifecycle operation's outcome, as the protected surface it went to reports it. */
export interface ConsoleLifecycleOutcome {
  id: string;
  operation: ConsoleLifecycleOperation;
  /** Whether the operation took effect, or for a revocation whether the ending is known. */
  ok: boolean;
  /** The HTTP status the protected surface answered, where it answered. */
  status?: number;
  /** The Mission's state, only where a signed response or signed evidence verified it. */
  state?: string;
  /** The termination reason that signed state reports, where it reports one. */
  reason?: string;
  /** One line for the operator. */
  detail: string;
}

/**
 * @spec mission-base#management, status#mission-lifecycle-endpoint (D1460
 * C-F1): the protected surfaces behind the operator console. `revoke` is the
 * record `DELETE` under the record operator's credential, then a separately
 * authorized signed read; `suspend`, `resume` and `complete` are requests to
 * the advertised Lifecycle endpoint under the console's own client
 * authentication. Each surface applies its own authorization, records its
 * acting party and cleans up its own grants; the console transitions nothing
 * in process.
 */
export interface ConsoleOperations {
  revoke(missionId: string): Promise<ConsoleLifecycleOutcome>;
  transition(missionId: string, operation: Exclude<ConsoleLifecycleOperation, "revoke">): Promise<ConsoleLifecycleOutcome>;
}

/** A console request refused before any protected surface is called: its HTTP status and message. */
export class ConsoleRequestError extends Error {
  constructor(
    readonly status: 400 | 503,
    message: string,
  ) {
    super(message);
    this.name = "ConsoleRequestError";
  }
}

export interface ConsoleDeps {
  kernel: MissionKernel;
  /**
   * The protected lifecycle surfaces (see {@link ConsoleOperations}). Absent
   * where the console has none, as on the path without an authorization
   * server: there it offers no lifecycle operation.
   */
  operations?: ConsoleOperations;
  ars: AccessRequestService;
  transparency: TransparencyService;
  /** Retrieve retained evidence by digest for the timeline (feed-driven, D32). */
  retrieveEvidence: (missionId: string, digest: string) => unknown | undefined;
  producerJwks: { keys: JWK[] };
  serviceJwks: { keys: JWK[] };
  /** Receipt lookup by statement (M10 registration returns these). */
  receiptFor: (statement: SignedStatement) => { jws: string; index: number; treeSize: number } | undefined;
  /** @spec activity-log — OPTIONAL producer sources for the joined Activity Log
   * (see {@link ActivityDeps}). Absent leaves the surface working with empty
   * timelines (lineage still resolves from the kernel). */
  activity?: ActivityDeps;
}

export interface FleetRow {
  id: string;
  /** The OBSERVED lifecycle state: `active`, `suspended` or `terminated`. */
  state: string;
  /** @spec mission#termination: present exactly when `state` is `terminated`. */
  termination?: Termination;
  version: number;
  subject: string;
  /** The Approver's subject, from the record's `approval_basis.consent_principal`. */
  approver: string;
  predecessor?: string;
}

export interface TimelineRow {
  producer: string;
  evidence_type: string;
  digest: string;
  verified: boolean;
  detail?: string;
}

export class ConsoleBff {
  readonly sessions = new SessionStore();
  constructor(private readonly deps: ConsoleDeps) {}

  // --- Approver console ---------------------------------------------------

  /** The approver's queue: pending ARAP tasks awaiting adjudication. */
  approverQueue(session: Session | undefined): Array<{ id: string; mission_id: string; action: string; subject: string }> {
    requireRole(session, "approver");
    return this.deps.ars.pending();
  }

  async adjudicateTask(
    session: Session | undefined,
    taskId: string,
    decision: "approve" | "deny",
    csrf: string,
  ): Promise<{ approved: boolean }> {
    const s = requireRole(session, "approver", { write: true, csrf });
    const approval = await this.deps.ars.adjudicate(taskId, decision, s.sub);
    return { approved: approval !== null };
  }

  // --- Operator console ---------------------------------------------------

  /** @spec mission-management: fleet enumeration. */
  fleet(session: Session | undefined): FleetRow[] {
    requireRole(session, "operator");
    return this.deps.kernel.allMissions().map((m: MissionRecord) => {
      const observed = this.deps.kernel.applyExpiry(m);
      return {
        id: m.id,
        state: observed.state,
        ...(observed.termination ? { termination: observed.termination } : {}),
        version: observed.version,
        subject: m.subject.sub,
        approver: m.approval_basis.consent_principal.sub,
        ...(m.predecessor ? { predecessor: m.predecessor } : {}),
      };
    });
  }

  /**
   * @spec status#legal-transitions, mission-base#management,
   * status#mission-lifecycle-endpoint (D1460 C-F1): an operator lifecycle
   * operation, sent to its protected surface ({@link ConsoleOperations}).
   * The session's role and CSRF token are checked first; an operation outside
   * the four is refused 400, and a console without protected surfaces refuses
   * every operation 503, before any surface is called.
   */
  async lifecycle(session: Session | undefined, missionId: string, op: string, csrf: string): Promise<ConsoleLifecycleOutcome> {
    requireRole(session, "operator", { write: true, csrf });
    if (!(CONSOLE_LIFECYCLE_OPERATIONS as readonly string[]).includes(op)) {
      throw new ConsoleRequestError(400, `unknown lifecycle operation: ${JSON.stringify(op)}`);
    }
    const operations = this.deps.operations;
    if (!operations) throw new ConsoleRequestError(503, "this console has no protected lifecycle surface");
    const operation = op as ConsoleLifecycleOperation;
    return operation === "revoke" ? operations.revoke(missionId) : operations.transition(missionId, operation);
  }

  /**
   * @spec D32: the evidence timeline IS the verified transparency feed. Walk
   * the mission's feed, retrieve evidence, run the five-step verification, and
   * render each statement as a verified or failed row. Tampering shows as a
   * failed row rather than being hidden.
   */
  async timeline(session: Session | undefined, missionId: string): Promise<TimelineRow[]> {
    requireRole(session, "operator");
    const feed = this.deps.transparency.feed(missionId);
    const rows: TimelineRow[] = [];
    for (const statement of feed) {
      const receipt = this.deps.receiptFor(statement);
      const evidence = this.deps.retrieveEvidence(missionId, statement.digest);
      const typePayload = decodeType(statement.jws);
      if (!receipt || evidence === undefined) {
        rows.push({ producer: statement.producer, evidence_type: typePayload, digest: statement.digest, verified: false, detail: "evidence or receipt unavailable" });
        continue;
      }
      const res = await verifyTransparentStatement({
        statement,
        receipt,
        evidence: evidence as never,
        producerJwks: this.deps.producerJwks,
        serviceJwks: this.deps.serviceJwks,
        expectedMissionId: missionId,
      });
      rows.push({
        producer: statement.producer,
        evidence_type: typePayload,
        digest: statement.digest,
        verified: res.ok,
        ...(res.ok ? {} : { detail: `failed at step ${res.step}: ${res.reason}` }),
      });
    }
    return rows;
  }

  // --- Agent Activity Log (read-side join over the unified evidence) ---------

  /**
   * @spec activity-log (AAM Agent Activity Log) — the joined, per-task-run
   * timeline: read the producer-retained records (D32) through the injected
   * accessors and join them by Mission + lineage into the task-run graph rooted
   * at `missionId` (template -> dispatched Mission -> continued hops -> Child
   * Missions). Pure read; no evidence moves. Operator-facing.
   */
  activityLog(session: Session | undefined, missionId: string): ActivityRun {
    requireRole(session, "operator");
    return buildActivityLog(missionId, this.activitySources());
  }

  /**
   * @spec activity-log — the trace-grouped view: the whole task run as one flat
   * ordered sequence of records sharing `trace_id`, across producers.
   */
  activityByTrace(session: Session | undefined, traceId: string): ActivityEntry[] {
    requireRole(session, "operator");
    return activityByTrace(traceId, this.activitySources());
  }

  /** Gather the injected producer sources + kernel lineage into one join input.
   * `all()`/`ingestionRecords()` return every Mission's records; the join filters
   * per node, so a whole task-run graph (root + descendants) is covered. */
  private activitySources(): {
    evidence: Evidence[];
    containment: ContainmentEvidence[];
    missions: MissionLineage[];
  } {
    const a = this.deps.activity;
    const evidence: Evidence[] = [];
    for (const reader of a?.evidence ?? []) evidence.push(...reader.all());
    if (a?.issuerEvidence) evidence.push(...a.issuerEvidence.ingestionRecords());
    const containment: ContainmentEvidence[] = a?.issuerEvidence ? [...a.issuerEvidence.containmentRecords()] : [];
    const missions: MissionLineage[] = this.deps.kernel.allMissions().map((m: MissionRecord) => ({
      id: m.id,
      ...(m.parent ? { parent: m.parent } : {}),
      ...(m.template ? { template: m.template } : {}),
      ...(m.predecessor ? { predecessor: m.predecessor } : {}),
    }));
    return { evidence, containment, missions };
  }
}

function decodeType(jws: string): string {
  try {
    const payload = JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString());
    return (payload.evidence_type as string) ?? "unknown";
  } catch {
    return "unknown";
  }
}
