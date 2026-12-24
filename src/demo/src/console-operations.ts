/**
 * @spec mission-base#management, status#mission-lifecycle-endpoint,
 *   status#conditional-revocation (D1460 C-F1)
 *
 * The shared demo console's protected lifecycle surfaces. `revoke` is the
 * record operator's `DELETE` with HTTP Basic, then the signed read the
 * Mission's own client is separately authorized for, interpreted by the
 * D1441 C table, each at the record endpoint the issuer's validated metadata
 * advertises, read for each revocation (D1466 R5-C4). `suspend`, `resume` and `complete` are requests to the
 * advertised Lifecycle endpoint under the lifecycle console's private-key JWT,
 * each verified by the Status consumer checks. The console holds neither the
 * kernel nor any in-process transition: each surface applies its own
 * authorization and records its own acting party.
 */
import type { ConsoleLifecycleOutcome, ConsoleOperations } from "@mission/console-bff";
import {
  type LifecycleConsoleCredentials,
  newLifecycleRequest,
  transmitLifecycle,
  verifyLifecycleResponse,
} from "./lifecycle-client.js";
import { type EvidenceRead, isSignedStatusMediaType, revokeWithEvidence } from "./revocation-evidence.js";

export interface ProtectedConsoleOptions {
  /** The authorization server's issuer identifier. */
  issuer: string;
  /** The record operator's HTTP Basic credential: revocation and nothing else. */
  recordOperator: { id: string; secret: string };
  /** The lifecycle console's own client credential. */
  lifecycleConsole: LifecycleConsoleCredentials;
  /** The separately authorized evidence read after a revocation. */
  evidence: () => Promise<EvidenceRead>;
  /** The Status signing keys the console trusts for Lifecycle responses. */
  trustedKids: readonly string[];
  /** Development only: revoke, read and send Lifecycle requests over `http` at a loopback host (D1468, D1470). */
  allowLoopbackHttp?: boolean;
}

/** The error code of a refused Lifecycle request, where its body names one. */
function errorOf(text: string): string | undefined {
  try {
    const error = (JSON.parse(text) as { error?: unknown }).error;
    return typeof error === "string" ? error : undefined;
  } catch {
    return undefined;
  }
}

export function protectedConsoleOperations(opts: ProtectedConsoleOptions): ConsoleOperations {
  return {
    async revoke(missionId: string): Promise<ConsoleLifecycleOutcome> {
      const { del, evidence, interpretation } = await revokeWithEvidence({
        issuer: opts.issuer,
        id: missionId,
        operator: opts.recordOperator,
        evidence: await opts.evidence(),
        allowLoopbackHttp: opts.allowLoopbackHttp === true,
      });
      const status =
        del.kind === "ended"
          ? 204
          : del.kind === "precondition-failed"
            ? 412
            : del.kind === "refused" || del.kind === "not-confirmed"
              ? del.status
              : undefined;
      return {
        id: missionId,
        operation: "revoke",
        ok: interpretation.ending === "confirmed" || interpretation.ending === "established",
        ...(status !== undefined ? { status } : {}),
        ...(evidence.kind === "verified" ? { state: evidence.state, ...(evidence.reason ? { reason: evidence.reason } : {}) } : {}),
        detail: interpretation.next ? `${interpretation.message}; ${interpretation.next}` : interpretation.message,
      };
    },

    async transition(missionId, operation): Promise<ConsoleLifecycleOutcome> {
      const request = newLifecycleRequest(missionId, { operation });
      const res = await transmitLifecycle(opts.issuer, opts.lifecycleConsole, request, { allowLoopbackHttp: opts.allowLoopbackHttp === true });
      if (res.status !== 200) {
        const error = errorOf(res.text);
        return { id: missionId, operation, ok: false, status: res.status, detail: `${operation} refused (${res.status}${error ? ` ${error}` : ""})` };
      }
      if (!isSignedStatusMediaType(res.contentType)) {
        return { id: missionId, operation, ok: true, status: 200, detail: `${operation} answered 200; its response did not verify as a current observation (unexpected media type)` };
      }
      const verdict = await verifyLifecycleResponse(res.text, {
        issuer: opts.issuer,
        client: opts.lifecycleConsole,
        request,
        trustedKids: opts.trustedKids,
        allowLoopbackHttp: opts.allowLoopbackHttp === true,
      });
      if (verdict.kind !== "observation") {
        const why = verdict.kind === "refused" ? verdict.reason : "an expired replay";
        return { id: missionId, operation, ok: true, status: 200, detail: `${operation} answered 200; its response did not verify as a current observation (${why})` };
      }
      const state = typeof verdict.mission.state === "string" ? verdict.mission.state : undefined;
      const reason = (verdict.mission.termination as { reason?: unknown } | undefined)?.reason;
      return {
        id: missionId,
        operation,
        ok: true,
        status: 200,
        ...(state ? { state } : {}),
        ...(typeof reason === "string" ? { reason } : {}),
        detail: state ? `${operation} confirmed; signed state ${state}` : `${operation} confirmed`,
      };
    },
  };
}
