/**
 * @spec mission-base#approval, commitments#approval-event (#2095): "A retried
 * or duplicate delivery of one approval decision MUST receive the outcome of
 * the first, the same response or the same refusal, and MUST NOT create a
 * second Mission or yield a second grant."
 *
 * A browser approval decision answers 303 to the authorization endpoint's
 * resume, and oidc-provider produces the authorization response there,
 * destroying the interaction as it does. Until then a repeated decision is
 * answered the same 303 (the approval hold, approval-hold.ts). After it, the
 * interaction is gone, so the response the resume produced is recorded here
 * and a repeated decision receives it:
 *
 * 1. `decide()` marks the interaction result it completes with the decision
 *    and the Approver and Subject it was made by ({@link DECISION_RESULT}).
 *    Only that route writes the mark, so a completion no decision made (the
 *    approval page's own refusal) records nothing.
 * 2. At the resume, the authorization response (a 303 to the request's
 *    `redirect_uri` carrying the code or the error, with `state` and `iss`)
 *    is recorded on the approval event's row in the kernel store, once,
 *    with the interaction's own expiry.
 * 3. A decision that finds no interaction receives that Location again only
 *    for the same Approver and Subject, on the same interaction (its cookie
 *    and its uid), with the same decision, before the interaction would have
 *    expired. Anything else is refused as an unknown interaction is. The
 *    recovery replays the recorded Location and touches nothing else: no
 *    code is minted, saved, restored or extended, and no grant or Mission is
 *    written. A code already redeemed or expired then fails at the token
 *    endpoint as any reused code does.
 *
 * A decision racing the resume waits for it ({@link ResumeTracker}), and an
 * interaction the resume consumed is never stored again
 * ({@link consumedInteractionGuard}), so a delivery that read the interaction
 * before the resume consumed it also receives the recorded outcome.
 *
 * In-process: the reference AS runs as one process (D663), as the holds do.
 */
import { type Adapter, type AdapterFactory, errors } from "oidc-provider";
import type Provider from "oidc-provider";
import type { MissionKernel } from "../kernel/kernel.js";
import { INTERACTION_TTL_S, PROVIDER_CLOCK_TOLERANCE_S } from "../kernel/interaction-lifetime.js";

/**
 * Interaction-result member naming the decision that completed the
 * interaction. Written only by `decide()`; an oidc-provider result member, so
 * a client never sends it.
 */
export const DECISION_RESULT = "mission_approval_decision";

/** The decision an interaction result records, and who made it. */
export interface DecisionRecord {
  decision: "approve" | "deny";
  approver: { iss: string; sub: string };
  subject: { iss: string; sub: string };
}

function decisionOf(result: unknown): DecisionRecord | undefined {
  const mark = (result as Record<string, unknown> | undefined)?.[DECISION_RESULT] as DecisionRecord | undefined;
  if (!mark || (mark.decision !== "approve" && mark.decision !== "deny")) return undefined;
  return mark;
}

/** The resumes of one provider in flight, by interaction uid. */
export class ResumeTracker {
  private readonly inFlight = new Map<string, Promise<void>>();

  /** Run the resume of interaction `uid`, registered before it starts. */
  async track<T>(uid: string, resume: () => Promise<T>): Promise<T> {
    let finish!: () => void;
    const finished = new Promise<void>((r) => {
      finish = r;
    });
    const settled = Promise.all([this.inFlight.get(uid), finished]).then(() => undefined);
    this.inFlight.set(uid, settled);
    void settled.then(() => {
      if (this.inFlight.get(uid) === settled) this.inFlight.delete(uid);
    });
    try {
      return await resume();
    } finally {
      finish();
    }
  }

  /** Settles once every resume of `uid` in flight now has finished. */
  async settled(uid: string): Promise<void> {
    await this.inFlight.get(uid);
  }
}

/** Whether `location` addresses the endpoint `redirectUri` names (its query and fragment aside). */
function addresses(location: string, redirectUri: unknown): boolean {
  if (typeof redirectUri !== "string") return false;
  try {
    const to = new URL(location);
    const registered = new URL(redirectUri);
    return to.origin === registered.origin && to.pathname === registered.pathname;
  } catch {
    return false;
  }
}

interface ConsumedInteraction {
  uid: string;
  exp?: number;
  result?: unknown;
  params?: Record<string, unknown>;
}

/**
 * At a resume that has answered: record the authorization response it gave
 * the client, when a decision completed the interaction it consumed. A
 * response that is not a redirect to the request's `redirect_uri` (another
 * prompt, the account-switch confirmation, an error page, a `form_post`
 * response) records nothing. A record that fails leaves a repeat refused as
 * an unknown interaction is; it never changes the response.
 */
export function recordResumeOutcome(
  kernel: MissionKernel,
  approvalEventId: (uid: string) => string,
  ctx: { status: number; response: { get(field: string): string }; oidc?: { entities?: unknown; params?: unknown } },
): void {
  const interaction = (ctx.oidc?.entities as { Interaction?: ConsumedInteraction } | undefined)?.Interaction;
  const decision = decisionOf(interaction?.result);
  if (!interaction || !decision || typeof interaction.exp !== "number") return;
  const location = ctx.response.get("location");
  const redirectUri =
    (ctx.oidc?.params as { redirect_uri?: unknown } | undefined)?.redirect_uri ?? interaction.params?.redirect_uri;
  if (ctx.status !== 303 || !location || !addresses(location, redirectUri)) return;
  try {
    kernel.recordApprovalOutcome({
      approvalEventId: approvalEventId(interaction.uid),
      approver: decision.approver,
      subject: decision.subject,
      clientId: String(interaction.params?.client_id),
      decision: decision.decision,
      location,
      expiresAt: new Date(interaction.exp * 1000).toISOString(),
    });
  } catch {
    // Nothing recorded: a repeat is refused, never answered differently.
  }
}

/**
 * The outcome a repeated decision on interaction `uid` receives, read once
 * every resume of the interaction in flight has finished: the recorded
 * Location when the repeat is the same decision by the same Approver for the
 * same Subject on the same interaction, before the interaction would have
 * expired. Undefined otherwise.
 */
export async function recoveredOutcome(input: {
  kernel: MissionKernel;
  resumes: ResumeTracker;
  uid: string;
  approvalEventId: string;
  /** The interaction uid the request's interaction cookie names. */
  interactionCookie: string | undefined;
  decision: unknown;
  approver: { iss: string; sub: string };
  subject: { iss: string; sub: string };
}): Promise<string | undefined> {
  await input.resumes.settled(input.uid);
  if (input.interactionCookie !== input.uid) return undefined;
  const outcome = input.kernel.approvalOutcome(input.approvalEventId);
  if (!outcome || !(Date.parse(outcome.expiresAt) > Date.now())) return undefined;
  const same =
    outcome.decision === input.decision &&
    outcome.approver.iss === input.approver.iss &&
    outcome.approver.sub === input.approver.sub &&
    outcome.subject.iss === input.subject.iss &&
    outcome.subject.sub === input.subject.sub;
  return same ? outcome.location : undefined;
}

/**
 * The provider's `Interaction` storage, with an interaction that was
 * destroyed never stored again under its uid: a delivery that read it before
 * the resume consumed it fails as an unknown interaction instead of restoring
 * it, so its repeat receives the recorded outcome. A consumed uid is
 * remembered for as long as an interaction can live.
 */
export function consumedInteractionGuard(factory: AdapterFactory): AdapterFactory {
  return (name: string) => {
    const inner = factory(name);
    if (name !== "Interaction") return inner;
    const consumed = new Map<string, number>();
    const prune = (now: number) => {
      for (const [uid, until] of consumed) if (until <= now) consumed.delete(uid);
    };
    const guarded: Adapter = {
      upsert(id, payload, expiresIn) {
        const now = Date.now();
        prune(now);
        if (consumed.has(id)) return Promise.reject(new errors.SessionNotFound("interaction session not found"));
        return inner.upsert(id, payload, expiresIn);
      },
      find: (id) => inner.find(id),
      findByUid: (uid) => inner.findByUid(uid),
      findByUserCode: (userCode) => inner.findByUserCode(userCode),
      consume: (id) => inner.consume(id),
      destroy(id) {
        const now = Date.now();
        prune(now);
        consumed.set(id, now + (INTERACTION_TTL_S + PROVIDER_CLOCK_TOLERANCE_S) * 1000);
        return inner.destroy(id);
      },
      revokeByGrantId: (grantId) => inner.revokeByGrantId(grantId),
    };
    return guarded;
  };
}

const registry = new WeakMap<Provider, ResumeTracker>();

export function registerResumeTracker(provider: Provider, resumes: ResumeTracker): void {
  registry.set(provider, resumes);
}

export function resumeTrackerOf(provider: Provider): ResumeTracker {
  const resumes = registry.get(provider);
  if (!resumes) throw new Error("this provider tracks no resumes");
  return resumes;
}
