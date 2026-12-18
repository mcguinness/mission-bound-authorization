import { decodeJwt, generateKeyPair } from "jose";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { withTransaction } from "@mission/store";
import { DERIVATION_POLICY } from "@mission/demo-data";
import {
  type ApprovalBasisDirect,
  type ContainmentPolicy,
  deriveAttenuationRoot,
  LifecycleConflictError,
  MissionKernel,
  type MissionRecord,
  ObservationWatermarkError,
  STATUS_INVALID,
  STATUS_SUSPENDED,
  STATUS_VALID,
  StaleVersionError,
  validateMissionIntent,
} from "../src/index.js";
import { HOLDER_JWK, TEST_OPERATIONS } from "./attenuation.helper.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

let statusKey: CryptoKey;
beforeAll(async () => { statusKey = (await generateKeyPair("ES256")).privateKey; });
function setup(issuer = "https://issuer-one.test", options: { containmentPolicy?: ContainmentPolicy } = {}) {
  const expiresAt = FIXTURE_EXPIRES_AT;
  const commits = vi.fn();
  const clock = { at: new Date("2026-09-01T00:00:00Z") };
  const kernel = new MissionKernel({ issuer, policy: DERIVATION_POLICY as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["agent"], ["bob"]),
    statusKey, statusKid: "status", now: () => clock.at, onLifecycleCommit: commits, ...options });
  const record = kernel.approve({ intent: validateMissionIntent(JSON.stringify({ goal: "Read an invoice", target_resources: [DERIVATION_POLICY.ceiling[0].resource], expires_at: expiresAt, requested_derivation_limit: 1 })),
    subject: { iss: issuer, sub: "alice" }, approver: { iss: issuer, sub: "bob" }, clientId: "agent", approvalEventId: "approval" });
  commits.mockClear();
  return { kernel, record, commits, clock };
}

describe("single-process control-plane fault boundaries", () => {
  it("a stale lifecycle snapshot cannot overwrite a committed version", () => {
    const { kernel, record, commits } = setup();
    try {
      kernel.transition(record.id, "suspend");
      const before = kernel.get(record.id);
      const seam = kernel as unknown as {
        setState: (
          record: MissionRecord,
          state: "terminated",
          opts: { termination: { reason: string } },
        ) => MissionRecord;
      };
      expect(() => seam.setState(record, "terminated", { termination: { reason: "revoked" } })).toThrow(
        LifecycleConflictError,
      );
      expect(kernel.get(record.id)).toEqual(before);
      expect(commits).toHaveBeenCalledTimes(1);
    } finally { kernel.db.close(); }
  });
  it("an outer rollback restores lifecycle state and emits no transition", () => {
    const { kernel, record, commits } = setup();
    try {
      expect(() => withTransaction(kernel.db, () => {
        kernel.transition(record.id, "revoke");
        expect(commits).not.toHaveBeenCalled();
        expect(kernel.get(record.id)?.termination?.reason).toBe("revoked");
        throw new Error("outer fault");
      })).toThrow("outer fault");
      expect(kernel.get(record.id)).toEqual(record);
      expect(commits).not.toHaveBeenCalled();
      kernel.transition(record.id, "revoke");
      expect(commits).toHaveBeenCalledTimes(1);
      expect(commits.mock.calls[0]![0]).toMatchObject({
        state: "terminated",
        termination: { reason: "revoked", version: record.version + 1 },
        version: record.version + 1,
      });
      expect(Object.isFrozen(commits.mock.calls[0]![0])).toBe(true);
    } finally { kernel.db.close(); }
  });
  it("a counter reservation rolls back with its caller transaction and never exceeds its cap", () => {
    const { kernel, record } = setup();
    try {
      expect(() => withTransaction(kernel.db, () => {
        kernel.gateDerivation(record.id);
        throw new Error("artifact construction failed");
      })).toThrow("artifact construction failed");
      expect(kernel.get(record.id)?.derivation_count).toBe(0);
      expect(kernel.gateDerivation(record.id).derivation_count).toBe(1);
      expect(() => kernel.gateDerivation(record.id)).toThrow("derivation cap exhausted");
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
    } finally { kernel.db.close(); }
  });
  it("a derivation admitted from a stale snapshot cannot overshoot the cap", () => {
    const { kernel, record } = setup();
    const readRecord = kernel.applyExpiry.bind(kernel);
    // The failpoint: the last derivation commits between this caller's read of
    // the record and its own admission write, so the caller holds a snapshot
    // that still shows the cap free. Admission is decided by the stored count
    // in the write, not by that snapshot.
    const gate = vi.spyOn(kernel, "applyExpiry").mockImplementationOnce((r) => {
      const fresh = readRecord(r);
      kernel.db
        .prepare("UPDATE missions SET derivation_count = derivation_count + 1 WHERE id = ?")
        .run(record.id);
      return fresh;
    });
    try {
      expect(() => kernel.gateDerivation(record.id)).toThrow("derivation cap exhausted");
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
    } finally { gate.mockRestore(); kernel.db.close(); }
  });
  it("an expiry materialized under a transition refuses the operation once, at one version", () => {
    const { kernel, record, commits, clock } = setup();
    try {
      clock.at = new Date(Date.parse(FIXTURE_EXPIRES_AT) + 31 * 86_400_000);
      // The expiry clock materializes `expired` inside this call. The revoke is
      // then illegal from the state that commit left, and the refusal names it.
      expect(() => kernel.transition(record.id, "revoke")).toThrow(LifecycleConflictError);
      expect(() => kernel.transition(record.id, "revoke")).toThrow("expired");
      const after = kernel.get(record.id);
      expect(after?.state).toBe("terminated");
      expect(after?.termination?.reason).toBe("expired");
      expect(after?.version).toBe(record.version + 1);
      expect(commits).toHaveBeenCalledTimes(1);
      expect(commits.mock.calls[0]![0]).toMatchObject({ state: "terminated", termination: { reason: "expired" } });
    } finally { kernel.db.close(); }
  });
  it("an expiry materialized under a guarded transition makes the caller's earlier version stale (@spec status#idempotency, #250)", () => {
    const { kernel, record, commits, clock } = setup();
    try {
      clock.at = new Date(Date.parse(FIXTURE_EXPIRES_AT) + 31 * 86_400_000);
      // The guard is compared with the record the expiry left, so the version
      // the caller observed before it is stale, not a conflict with `expired`.
      expect(() => kernel.transition(record.id, "revoke", { expectedVersion: record.version })).toThrow(
        StaleVersionError,
      );
      const after = kernel.get(record.id);
      expect(after?.termination?.reason).toBe("expired");
      expect(after?.version).toBe(record.version + 1);
      expect(commits).toHaveBeenCalledTimes(1);
      // The version the expiry left passes the guard; the transition rule refuses.
      expect(() => kernel.transition(record.id, "revoke", { expectedVersion: record.version + 1 })).toThrow(
        LifecycleConflictError,
      );
      expect(commits).toHaveBeenCalledTimes(1);
    } finally { kernel.db.close(); }
  });
  it("one-issuer stores refuse foreign records and independent issuers can retain the same local id", () => {
    const a = setup();
    const b = setup("https://issuer-two.test");
    try {
      expect(() =>
        b.kernel.insertRecord(a.record, undefined, {
          source: { inherited: a.kernel.committedSourceBinding(a.record.id) },
          audiences: "fresh", renewal: { form: "refresh" },
        }),
      ).toThrow("record issuer does not own this kernel");
      b.kernel.insertRecord(
        {
          ...b.record,
          id: a.record.id,
          approval_event_id: "second-approval",
          // The copy's explicit activation names its own approval event
          // (@spec mission#record-principal-members).
          approval_basis: {
            ...(b.record.approval_basis as ApprovalBasisDirect),
            activation: { approval_event_id: "second-approval" },
          },
          status_list_idx: null,
        },
        undefined,
        { source: { inherited: b.kernel.committedSourceBinding(b.record.id) }, audiences: "fresh", renewal: { form: "refresh" } },
      );
      b.kernel.transition(a.record.id, "revoke");
      expect(b.kernel.get(a.record.id)?.termination?.reason).toBe("revoked");
      expect(a.kernel.get(a.record.id)?.state).toBe("active");
      expect(a.kernel.get(a.record.id)?.issuer).not.toBe(b.kernel.get(a.record.id)?.issuer);
    } finally { a.kernel.db.close(); b.kernel.db.close(); }
  });
});

/**
 * @spec control-plane#state-surfaces — the existing state surfaces, inventoried.
 *
 * One committed transition is reported by every surface the issuer serves, in
 * that surface's own semantics: the Status observation and introspection carry
 * the state and its version, the Status List carries the state's bit, and the
 * lifecycle commit (the Signals event's source) carries the transition and its
 * version. No surface is a parallel snapshot, and a refused request moves none
 * of them.
 */
describe("control-plane state surfaces (#250)", () => {
  it("reports one committed transition at one version on Status, introspection, the Status List and the lifecycle commit, and a refused stale request moves none of them", () => {
    const { kernel, record, commits } = setup();
    try {
      const idx = kernel.participateInStatusList(record.id);
      const surfaces = () => {
        const stored = kernel.get(record.id) as MissionRecord;
        const status = kernel.statusObservation(record.id, { requester: "svc:reader" }).payload.mission as Record<
          string,
          unknown
        >;
        const introspection = kernel.introspectionMission(stored);
        const entry = kernel.statusListEntries().find((e) => e.idx === idx);
        return {
          status: [status.state, status.version],
          introspection: [introspection.state, introspection.version],
          bit: entry?.bit,
        };
      };
      expect(surfaces()).toEqual({
        status: ["active", record.version],
        introspection: ["active", record.version],
        bit: STATUS_VALID,
      });

      const suspended = kernel.transition(record.id, "suspend", { expectedVersion: record.version });
      expect(suspended.version).toBe(record.version + 1);
      const afterSuspend = {
        status: ["suspended", suspended.version],
        introspection: ["suspended", suspended.version],
        bit: STATUS_SUSPENDED,
      };
      expect(surfaces()).toEqual(afterSuspend);
      expect(commits).toHaveBeenCalledTimes(1);
      expect(commits.mock.calls[0]![0]).toMatchObject({
        id: record.id,
        prior_state: "active",
        state: "suspended",
        version: suspended.version,
      });

      // The caller's guard predates the suspend: refused, and nothing moves.
      expect(() => kernel.transition(record.id, "revoke", { expectedVersion: record.version })).toThrow(
        StaleVersionError,
      );
      expect(surfaces()).toEqual(afterSuspend);
      expect(commits).toHaveBeenCalledTimes(1);

      const revoked = kernel.transition(record.id, "revoke", { expectedVersion: suspended.version });
      expect(surfaces()).toEqual({
        status: ["terminated", revoked.version],
        introspection: ["terminated", revoked.version],
        bit: STATUS_INVALID,
      });
      expect(commits).toHaveBeenCalledTimes(2);
      expect(commits.mock.calls[1]![0]).toMatchObject({
        prior_state: "suspended",
        state: "terminated",
        termination: { reason: "revoked", version: revoked.version },
        version: revoked.version,
      });
    } finally { kernel.db.close(); }
  });
});

/**
 * @spec control-plane#fresh-observation — the observation point.
 *
 * The property under test is NOT that a commit during the signature is a
 * defect: an authenticated authoritative observation may be delivered inside
 * its own validity, and a later commit makes the delivered snapshot OLDER
 * without re-dating it. What must hold is that the timestamps belong to the
 * observation, that a retained observation is never re-stamped, that expired
 * signed output is never served as fresh, and that the serving path reads
 * authoritative state.
 */
describe("control-plane state observations", () => {
  it("stamps an observation with its own observation point, not the clock at signature time", async () => {
    const { kernel, record, clock } = setup();
    try {
      const observed = kernel.statusObservation(record.id, { requester: "svc:reader" });
      const observedAt = Math.floor(clock.at.getTime() / 1000);
      expect(observed.iat).toBe(observedAt);
      expect(observed.exp).toBeGreaterThan(observedAt);
      // Two minutes pass before the signature is produced and delivered.
      clock.at = new Date(clock.at.getTime() + 120_000);
      const payload = decodeJwt(await kernel.signObservation(observed));
      expect(payload.iat).toBe(observedAt);
      expect(payload.exp).toBe(observed.exp);
      expect((payload.mission as { fresh_until: string }).fresh_until).toBe(
        new Date(observed.exp * 1000).toISOString(),
      );
      expect(payload.iat).not.toBe(Math.floor(clock.at.getTime() / 1000));
    } finally {
      kernel.db.close();
    }
  });

  it("leaves a snapshot older when state commits during the signature, and re-dates nothing", async () => {
    const { kernel, record, clock } = setup();
    try {
      const observed = kernel.statusObservation(record.id, { requester: "svc:reader" });
      const at = kernel.observationWatermark(record.id);
      expect(observed.watermark).toEqual(at);
      // A narrowing transition commits while the signature is in flight.
      kernel.transition(record.id, "suspend");
      const now = kernel.observationWatermark(record.id);
      expect(now.version).toBeGreaterThan(observed.watermark.version);
      expect(now.commit).toBeGreaterThan(observed.watermark.commit);
      clock.at = new Date(clock.at.getTime() + 5_000);
      const payload = decodeJwt(await kernel.signObservation(observed));
      // The delivered envelope reports the state it observed, at the instant it
      // observed it. It is older than the current state; it is not re-dated,
      // and it carries no freshness it did not have at the observation point.
      expect(payload.iat).toBe(observed.iat);
      expect(payload.exp).toBe(observed.exp);
      expect(payload.mission).toMatchObject({ state: "active", version: observed.watermark.version });
    } finally {
      kernel.db.close();
    }
  });

  it("observes authoritative state, committing an expiry the observation itself materialized", async () => {
    const { kernel, record, commits, clock } = setup();
    try {
      clock.at = new Date(Date.parse(FIXTURE_EXPIRES_AT) + 31 * 86_400_000);
      const observed = kernel.statusObservation(record.id, { requester: "svc:reader" });
      // The observation read the stored row inside one transaction and the
      // expiry clock materialized there, so the reported state is the one that
      // committed, at the version that commit produced.
      expect(observed.payload.mission).toMatchObject({
        state: "terminated",
        termination: { reason: "expired", version: record.version + 1 },
        version: record.version + 1,
      });
      const stored = kernel.get(record.id);
      expect(stored?.termination?.reason).toBe("expired");
      expect(stored?.version).toBe(record.version + 1);
      expect(observed.watermark.version).toBe(stored?.version);
      expect(commits).toHaveBeenCalledTimes(1);
      const payload = decodeJwt(await kernel.signObservation(observed));
      expect(payload.mission).toMatchObject({ state: "terminated", termination: { reason: "expired" } });
    } finally {
      kernel.db.close();
    }
  });

  it("refuses an advanced observation only under the optional strict watermark policy", async () => {
    const permissive = setup();
    const strict = new MissionKernel({
      issuer: "https://issuer-strict.test",
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["agent"], ["bob"]),
      statusKey,
      statusKid: "status",
      strictObservationWatermark: true,
    });
    try {
      // Default policy: a commit during the signature does not refuse. The
      // invariant permits delivering the authoritative observation that was
      // taken, inside its own validity.
      const observed = permissive.kernel.statusObservation(permissive.record.id, {
        requester: "svc:reader",
      });
      permissive.kernel.transition(permissive.record.id, "suspend");
      await expect(permissive.kernel.signObservation(observed)).resolves.toContain(".");

      // Opt in, and the same sequence refuses instead. This is a deployment
      // choice that trades churn and reader starvation for a narrower window.
      const record = strict.approve({
        intent: validateMissionIntent(
          JSON.stringify({
            goal: "Read an invoice",
            target_resources: [DERIVATION_POLICY.ceiling[0].resource],
            expires_at: FIXTURE_EXPIRES_AT,
          }),
        ),
        subject: { iss: "https://issuer-strict.test", sub: "alice" },
        approver: { iss: "https://issuer-strict.test", sub: "bob" },
        clientId: "agent",
        approvalEventId: "approval-strict",
      });
      const strictObserved = strict.statusObservation(record.id, { requester: "svc:reader" });
      strict.transition(record.id, "suspend");
      await expect(strict.signObservation(strictObserved)).rejects.toThrow(ObservationWatermarkError);
    } finally {
      permissive.kernel.db.close();
      strict.db.close();
    }
  });
});

/**
 * @spec control-plane#serialization — the counter and its artifact.
 *
 * A conditional counter write stops cap overshoot; it does not couple the count
 * to the artifact it paid for. These exercise the reservation ledger's durable
 * operation and artifact identity and its recovery states. The rule under test
 * is that "unreleased" is AMBIGUOUS, so a count is never returned merely
 * because a local acknowledgement is missing.
 */
describe("control-plane derivation reservations", () => {
  const op = (n: number) => ({ operationId: `op-${n}`, artifactId: `art-${n}` });

  it("commits the count and its reservation as one unit", () => {
    const { kernel, record } = setup();
    try {
      expect(() =>
        withTransaction(kernel.db, () => {
          kernel.reserveDerivation(record.id, op(1));
          expect(kernel.get(record.id)?.derivation_count).toBe(1);
          throw new Error("artifact construction failed");
        }),
      ).toThrow("artifact construction failed");
      expect(kernel.get(record.id)?.derivation_count).toBe(0);
      expect(kernel.derivationReservations.find(record.issuer, record.id, "op-1")).toBeUndefined();
    } finally {
      kernel.db.close();
    }
  });

  it("never refunds a reservation that lost only its acknowledgement", async () => {
    const { kernel, record } = setup();
    try {
      const admitted = kernel.reserveDerivation(record.id, op(2));
      expect(admitted.reservation.kind).toBe("reserved");
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
      // The process is lost before the artifact is acknowledged. Recovery
      // records the ambiguity and KEEPS the count: no local acknowledgement is
      // not evidence that no artifact was accepted.
      await kernel.recoverAtBoot();
      const recovered = kernel.derivationReservations.get(
        admitted.reservation.reservation.reservationId,
      );
      expect(recovered?.state).toBe("unacknowledged");
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
      expect(kernel.derivationReservations.unacknowledged()).toHaveLength(1);
    } finally {
      kernel.db.close();
    }
  });

  it("replays a recorded artifact instead of counting a second derivation", () => {
    const { kernel, record } = setup();
    try {
      const first = kernel.reserveDerivation(record.id, op(3));
      kernel.releaseDerivation(first.reservation.reservation.reservationId, {
        artifactId: "art-3",
        completion: JSON.stringify({ grant: "the.signed.artifact" }),
      });
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
      // The same operation identity returns the recorded artifact, so a retry
      // of a committed operation neither counts again nor mints a second
      // artifact. The cap is 1 here, so a second count would refuse outright.
      const retry = kernel.reserveDerivation(record.id, op(3));
      expect(retry.reservation.kind).toBe("replay");
      expect(retry.reservation.reservation.state).toBe("released");
      expect(JSON.parse(retry.reservation.reservation.completion as string)).toEqual({
        grant: "the.signed.artifact",
      });
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
    } finally {
      kernel.db.close();
    }
  });

  it("gates a replay that has no recorded artifact, and never counts it twice", () => {
    const { kernel, record } = setup();
    try {
      // A reservation with nothing retained to replay: the count was spent, but
      // no artifact was recorded, so a retry must still mint one.
      kernel.reserveDerivation(record.id, { operationId: "op-6", artifactId: "art-6" });
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
      // The Mission is revoked before the retry arrives. The retry is GATED,
      // never admitted off an unvalidated record: only a recorded artifact is
      // returned ungated, because returning one produces nothing new.
      kernel.transition(record.id, "revoke");
      expect(() => kernel.reserveDerivation(record.id, { operationId: "op-6" })).toThrow(
        "is terminated (revoked)",
      );
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
    } finally {
      kernel.db.close();
    }
  });

  it("returns a counted derivation only on an authoritative non-acceptance", async () => {
    const { kernel, record } = setup();
    try {
      const admitted = kernel.reserveDerivation(record.id, op(4));
      const reservationId = admitted.reservation.reservation.reservationId;
      await kernel.recoverAtBoot();
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
      // An authoritative acceptance settles the row and leaves the count spent.
      const other = setup();
      const accepted = other.kernel.reserveDerivation(other.record.id, op(5));
      expect(
        other.kernel.reconcileDerivation(accepted.reservation.reservation.reservationId, {
          accepted: true,
          authority: "svc:issuance-log",
        }),
      ).toBe(true);
      expect(other.kernel.get(other.record.id)?.derivation_count).toBe(1);
      other.kernel.db.close();
      // An authoritative NON-acceptance is the only refund, and it is
      // attributable to the source that asserted it.
      expect(
        kernel.reconcileDerivation(reservationId, {
          accepted: false,
          authority: "svc:issuance-log",
        }),
      ).toBe(true);
      expect(kernel.get(record.id)?.derivation_count).toBe(0);
      const settled = kernel.derivationReservations.get(reservationId);
      expect(settled?.state).toBe("refunded");
      expect(settled?.settledBy).toBe("svc:issuance-log");
      // Settled once: a repeat neither refunds again nor moves the row.
      expect(
        kernel.reconcileDerivation(reservationId, { accepted: false, authority: "svc:issuance-log" }),
      ).toBe(false);
      expect(kernel.get(record.id)?.derivation_count).toBe(0);
    } finally {
      kernel.db.close();
    }
  });

  it("refuses a retry of a refunded operation identity rather than issue against a returned count", async () => {
    const { kernel, record } = setup();
    try {
      const admitted = kernel.reserveDerivation(record.id, op(7));
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
      // An authoritative non-acceptance returns the count. Nothing is held for
      // this operation identity any more, and nothing was retained to replay.
      expect(
        kernel.reconcileDerivation(admitted.reservation.reservation.reservationId, {
          accepted: false,
          authority: "svc:issuance-log",
        }),
      ).toBe(true);
      expect(kernel.get(record.id)?.derivation_count).toBe(0);

      // The identity is TERMINAL. Admitting the retry would either mint against
      // a derivation nobody is paying for, or re-reserve and count again under
      // one identity, which is how one operation ends up with two artifacts.
      await expect(
        deriveAttenuationRoot(kernel, statusKey, "as-token", {
          missionId: record.id,
          aud: DERIVATION_POLICY.ceiling[0].resource,
          clientId: "agent",
          cnfJwk: HOLDER_JWK,
          operations: TEST_OPERATIONS,
          operationId: "op-7",
        }),
      ).rejects.toThrow("was refunded");
      // No artifact, and the returned count stays returned.
      expect(kernel.get(record.id)?.derivation_count).toBe(0);
      expect(
        kernel.derivationReservations.get(admitted.reservation.reservation.reservationId)?.state,
      ).toBe("refunded");
    } finally {
      kernel.db.close();
    }
  });
});

/**
 * @spec control-plane#serialization — A PENDING RESERVATION IS EXCLUSIVE.
 *
 * The reservation is taken synchronously and the artifact is signed
 * asynchronously, so two callers presenting ONE operation identity could both
 * be admitted before either released: the second found a reservation with
 * nothing retained to replay and minted against the count the first had already
 * spent, and one counted derivation became two distinct signed artifacts with
 * different `jti`s. One in-flight owner per (mission, operation) closes it; the
 * other caller awaits that owner's outcome or recovers the recorded artifact.
 */
describe("control-plane concurrent derivations under one operation identity", () => {
  const rootInput = (missionId: string, operationId: string) => ({
    missionId,
    aud: DERIVATION_POLICY.ceiling[0].resource as string,
    clientId: "agent",
    cnfJwk: HOLDER_JWK,
    operations: TEST_OPERATIONS,
    operationId,
  });

  it("gives two overlapping callers the same artifact against one counted derivation", async () => {
    const { kernel, record } = setup();
    try {
      const input = rootInput(record.id, "op-overlap");
      // Both calls are in flight before either signature completes.
      const owner = deriveAttenuationRoot(kernel, statusKey, "as-token", input);
      const joiner = deriveAttenuationRoot(kernel, statusKey, "as-token", input);
      // The joiner's result is consumed FIRST here, the owner's second: the
      // outcome cannot depend on which caller reads it first.
      const second = await joiner;
      const first = await owner;
      expect(second.jti).toBe(first.jti);
      expect(second.root).toBe(first.root);
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
      // The cap here is 1, so a second count would have refused outright; what
      // the guard adds is that only ONE artifact exists for the one count.
      expect(kernel.derivationReservations.find(record.issuer, record.id, "op-overlap")?.artifactId).toBe(
        first.jti,
      );
    } finally {
      kernel.db.close();
    }
  });

  it("recovers the recorded artifact for a caller arriving after the owner completed", async () => {
    const { kernel, record } = setup();
    try {
      const input = rootInput(record.id, "op-sequential");
      const first = await deriveAttenuationRoot(kernel, statusKey, "as-token", input);
      // Nothing is in flight now, so this caller takes the recorded-artifact
      // path rather than joining an owner. Same artifact, same count.
      const retry = await deriveAttenuationRoot(kernel, statusKey, "as-token", input);
      expect(retry.jti).toBe(first.jti);
      expect(retry.root).toBe(first.root);
      expect(kernel.get(record.id)?.derivation_count).toBe(1);
    } finally {
      kernel.db.close();
    }
  });

  it("hands ownership to the next caller when the in-flight owner fails", async () => {
    const { kernel, record } = setup();
    try {
      // A failed owner produced no artifact, so the next caller must be able to
      // run rather than wait forever on a settled failure.
      const failing = kernel.exclusiveDerivation(record.id, "op-failed", async () => {
        throw new Error("signing failed");
      });
      const next = kernel.exclusiveDerivation(record.id, "op-failed", async () => "the-artifact");
      await expect(failing).rejects.toThrow("signing failed");
      expect(await next).toBe("the-artifact");
    } finally {
      kernel.db.close();
    }
  });
});

/**
 * @spec control-plane#emergency-deny (#250 step 4): event-driven containment is
 * the deployment's emergency deny intake. The caller supplies only the event,
 * and the issuer's own ContainmentPolicy picks what narrows. The commit is a
 * narrower effective set at a new version and nothing else: no state, expiry,
 * derivation limit or observation freshness moves, and the narrowing carries
 * no expiry of its own.
 */
describe("control-plane emergency narrowing (@spec control-plane#emergency-deny, #250)", () => {
  const held = DERIVATION_POLICY.ceiling[0];
  const removed = `${held.resource} ${held.actions[0]}`;
  const policy: ContainmentPolicy = {
    policy_version: "emergency-deny-1",
    rules: [{ rule_id: "contain-on-compromise", event_type: "credential.compromised", remove: [{ resource: held.resource, actions: [held.actions[0]!] }] }],
  };
  const pairs = (entries: Array<{ resource?: string; actions?: string[] }>) =>
    entries.flatMap((e) => (e.actions ?? []).map((a) => `${e.resource} ${a}`)).sort();

  it("a protected event narrows a suspended Mission without resuming it or moving its expiry, derivation limit or observation freshness, and the narrowing does not lapse", () => {
    const { kernel, record, clock } = setup(undefined, { containmentPolicy: policy });
    try {
      const suspended = kernel.transition(record.id, "suspend");
      const authority = pairs(kernel.effectiveAuthoritySet(suspended));
      expect(authority).toContain(removed);
      const prior = kernel.statusObservation(record.id, { requester: "svc:reader" });

      clock.at = new Date(clock.at.getTime() + 60_000);
      const { record: contained } = kernel.containOnEvent(record.id, {
        type: "credential.compromised",
        source: "idp-risk-feed",
        observed_at: clock.at.toISOString(),
        event_id: "risk-1",
      });
      // Only the narrowing commits: a new version, the same state, expiry and
      // derivation limit, and a strictly narrower effective set.
      expect(contained.version).toBe(suspended.version + 1);
      expect(contained.state).toBe("suspended");
      expect(contained.expires_at).toBe(suspended.expires_at);
      expect(contained.derivation_limit).toBe(suspended.derivation_limit);
      const narrowed = pairs(kernel.effectiveAuthoritySet(contained));
      expect(narrowed).not.toContain(removed);
      expect(narrowed.every((p) => authority.includes(p))).toBe(true);
      expect(contained.containment?.events.map((e) => e.source)).toEqual(["idp-risk-feed"]);

      // The next observation is a new read at the narrowed version, with the
      // ordinary freshness span: the deny information lengthened nothing.
      const next = kernel.statusObservation(record.id, { requester: "svc:reader" });
      expect(next.watermark.version).toBe(contained.version);
      expect(next.iat).toBe(Math.floor(clock.at.getTime() / 1000));
      expect(next.exp - next.iat).toBe(prior.exp - prior.iat);
      expect(next.payload.mission).toMatchObject({ state: "suspended", version: contained.version, containment_version: 1 });

      // The narrowing has no expiry: a resume and a day later, it still holds.
      kernel.transition(record.id, "resume");
      clock.at = new Date(clock.at.getTime() + 86_400_000);
      expect(pairs(kernel.effectiveAuthoritySet(kernel.get(record.id) as MissionRecord))).toEqual(narrowed);
    } finally {
      kernel.db.close();
    }
  });
});
