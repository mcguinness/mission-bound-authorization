/**
 * @spec control-plane#serialization, control-plane#fresh-observation — THE
 * LIFECYCLE RESPONSE SIGNING BOUNDARY.
 *
 * Response recording used to happen only after the response bytes existed, and
 * for `discharge` that meant after an awaited signature. A synchronous
 * `withTransaction` cannot span an asynchronous signing handler, so the fix is
 * a boundary rather than a bigger transaction: the nonce claim, the committed
 * operation outcome and enough immutable response material commit WITH the
 * transition, and the exact bytes are finalized (and, after a loss, recovered)
 * outside it.
 *
 * Covered here:
 *  - the crash after the transition and before signing: the retry replays the
 *    committed outcome instead of re-executing and conflicting;
 *  - the crash after signing and before response retention: the retained
 *    observation is signed again with its ORIGINAL `iat`/`exp`, so recovery
 *    reports the state at the observation point and re-dates nothing;
 *  - the crash before network delivery: retention precedes delivery, so the
 *    exact bytes are already replayable;
 *  - replay lookup runs BEFORE any state-dependent check, so a request that
 *    already succeeded still replays its success after the Mission moves on;
 *  - a retained response replays for the WHOLE nonce window, including a signed
 *    envelope past its own validity: @spec status#idempotency requires the
 *    original response on a byte-identical retransmit, and requires the window
 *    to be at least that response's validity span;
 *  - only the exchange that CLAIMED a nonce can finalize it, so a divergent
 *    retry's refusal can neither overwrite a committed success nor be retained
 *    in its place.
 */

import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Database, openStore } from "@mission/store";
import { CANONICAL_RESOURCE, DERIVATION_POLICY, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  type AuthorityEntry,
  type BuiltAs,
  buildAuthorizationServer,
  type LifecycleCommit,
  LIFECYCLE_ENDPOINT_KEY,
  LifecycleResponseStore,
  MISSION_DISCHARGE_SCOPE,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_RESUME_SCOPE,
  MISSION_STATUS_SCOPE,
  MissionKernel,
  type MissionRecord,
  validateMissionIntent,
} from "../src/index.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { type LifecycleTestClient, lifecycleAt, newLifecycleClient } from "./lifecycle-endpoint.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14561;
const ISSUER = `http://localhost:${PORT}`;
const EXPIRES_AT = FIXTURE_EXPIRES_AT;

let as: BuiltAs;
let server: Server;
let approvals = 0;
let nonces = 0;
const STOP = { id: "cpr-stop", secret: crypto.randomUUID() };

/** The operator's record DELETE of `missionId`: a revocation. */
const revokeByRecord = async (missionId: string): Promise<number> =>
  (
    await fetch(`${ISSUER}/missions/${encodeURIComponent(missionId)}`, {
      method: "DELETE",
      headers: { authorization: `Basic ${Buffer.from(`${STOP.id}:${STOP.secret}`).toString("base64")}` },
    })
  ).status;
const freshNonce = (): string => `nonce-cpr-${(nonces += 1)}`;

const proposal = (): AuthorityEntry[] => [
  { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
];

function approveOn(target: BuiltAs, issuer: string): MissionRecord {
  approvals += 1;
  return target.kernel.approve({
    intent: validateMissionIntent(
      JSON.stringify({
        goal: "Read invoices for the close",
        target_resources: [CANONICAL_RESOURCE],
        expires_at: EXPIRES_AT,
      }),
    ),
    proposedAuthority: proposal(),
    subject: { iss: issuer, sub: "alice" },
    approver: { iss: issuer, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-cpr-${approvals}`,
  });
}

function approveOnAs(): MissionRecord {
  return approveOn(as, ISSUER);
}

const lifecycleOn = (issuer: string, missionId: string, body: unknown): Promise<Response> =>
  fetch(`${issuer}/missions/${missionId}/lifecycle`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify(body),
  });

/** The console's registered Lifecycle client at the record-policy deployment. */
let consoleClient: LifecycleTestClient;

/**
 * A Lifecycle request at the advertised endpoint: a deployment with the record
 * policy serves no development route (D1468).
 */
const lifecycle = (missionId: string, body: unknown): Promise<Response> =>
  lifecycleAt(ISSUER, consoleClient, missionId, body);

/**
 * The payload of a signed Lifecycle response. A response recovered after its
 * bytes were lost is signed again over the retained observation, so its bytes
 * differ (ECDSA) while this payload, `iat` and `exp` included, is the original's.
 */
const signedPayload = (text: string): Record<string, unknown> => decodeJwt(text) as Record<string, unknown>;
const signedMission = (text: string): Record<string, unknown> =>
  signedPayload(text).mission as Record<string, unknown>;

/** The retained row for one exchange, straight out of the kernel database. */
const retained = (missionId: string, nonce: string): Record<string, unknown> | undefined =>
  as.kernel.db
    .prepare(
      `SELECT * FROM lifecycle_responses
       WHERE endpoint = ? AND principal = ? AND mission_id = ? AND nonce = ?`,
    )
    .get(LIFECYCLE_ENDPOINT_KEY, "svc:console", missionId, nonce) as
    | Record<string, unknown>
    | undefined;

/**
 * The state a crash between the transition transaction and the response leaves
 * behind: the claim and the committed outcome are durable, the bytes are not.
 */
const loseTheResponseBytes = (missionId: string, nonce: string): void => {
  as.kernel.db
    .prepare(
      `UPDATE lifecycle_responses SET state = 'committed', body = ''
       WHERE endpoint = ? AND principal = ? AND mission_id = ? AND nonce = ?`,
    )
    .run(LIFECYCLE_ENDPOINT_KEY, "svc:console", missionId, nonce);
};

describe("control-plane lifecycle response boundary", () => {
  beforeAll(async () => {
    consoleClient = await newLifecycleClient("svc:console");
    as = await buildAuthorizationServer({
      issuer: ISSUER,
      allowHeadlessAdjudication: true,
      // W2 (D1441): a revocation is the record policy's operator DELETE.
      missionRecords: { clients: [], operators: [{ ...STOP, owners: ["ap-agent"] }] },
      // The console, a registered Lifecycle client: a deployment with the
      // record policy serves no development route (D1468).
      testClients: [consoleClient.metadata],
      lifecycleClientGrants: {
        "svc:console": [MISSION_LIFECYCLE_SCOPE, MISSION_RESUME_SCOPE, MISSION_DISCHARGE_SCOPE, MISSION_STATUS_SCOPE],
      },
    });
    server = as.provider.listen(PORT);
  });
  afterAll(() => {
    server?.close();
  });

  it("retains the exact response before delivering it", async () => {
    const record = approveOnAs();
    const nonce = freshNonce();
    const res = await lifecycle(record.id, { operation: "suspend", nonce });
    expect(res.status).toBe(200);
    const delivered = await res.text();
    const row = retained(record.id, nonce);
    // The bytes the client received are the bytes already retained, so a loss
    // between retention and delivery replays rather than re-executes.
    expect(row?.state).toBe("final");
    expect(row?.body).toBe(delivered);
    expect(signedMission(delivered)).toMatchObject({
      id: record.id,
      state: "suspended",
      version: record.version + 1,
    });
  });

  it("replays a committed resume after the response was lost, instead of conflicting", async () => {
    const record = approveOnAs();
    expect((await lifecycle(record.id, { operation: "suspend", nonce: freshNonce() })).status).toBe(200);
    const nonce = freshNonce();
    const first = await lifecycle(record.id, { operation: "resume", nonce });
    expect(first.status).toBe(200);
    const original = await first.text();
    expect(as.kernel.get(record.id)?.state).toBe("active");
    const version = as.kernel.get(record.id)?.version;

    // Crash after the transition committed and before the response was signed
    // or retained. The claim and the outcome survived; the bytes did not.
    // `resume` is the sharp case: it is legal only from `suspended`, so
    // re-executing it would refuse an operation that in fact succeeded.
    loseTheResponseBytes(record.id, nonce);
    expect(retained(record.id, nonce)?.state).toBe("committed");

    const retry = await lifecycle(record.id, { operation: "resume", nonce });
    expect(retry.status).toBe(200);
    expect(signedPayload(await retry.text())).toEqual(signedPayload(original));
    // Recovery finalized the row from its retained material rather than
    // re-executing the operation, so the version did not move again.
    expect(retained(record.id, nonce)?.state).toBe("final");
    expect(as.kernel.get(record.id)?.version).toBe(version);
  });

  it("conflicts on the same retry when no claim was retained, which is what the claim fixes", async () => {
    const record = approveOnAs();
    expect((await lifecycle(record.id, { operation: "suspend", nonce: freshNonce() })).status).toBe(200);
    const nonce = freshNonce();
    expect((await lifecycle(record.id, { operation: "resume", nonce })).status).toBe(200);
    // Delete the whole row: the pre-fix behavior, where a lost process left no
    // record of a committed operation at all.
    as.kernel.db
      .prepare(
        `DELETE FROM lifecycle_responses
         WHERE endpoint = ? AND principal = ? AND mission_id = ? AND nonce = ?`,
      )
      .run(LIFECYCLE_ENDPOINT_KEY, "svc:console", record.id, nonce);
    const retry = await lifecycle(record.id, { operation: "resume", nonce });
    expect(retry.status).toBe(409);
    expect(await retry.json()).toMatchObject({ error: "conflict" });
  });

  it("compares the termination reason: complete replays byte for byte, a complete retry with a fresh nonce is idempotent, and complete on a Mission the record DELETE revoked is a conflict, the DELETE again 204 (@spec status#idempotency, #705)", async () => {
    const record = approveOnAs();
    const nonce = freshNonce();
    const first = await lifecycle(record.id, { operation: "complete", nonce });
    expect(first.status).toBe(200);
    const original = await first.text();
    const outcome = signedMission(original) as {
      state: string;
      termination?: { reason: string; version: number };
      version: number;
    };
    expect(outcome.state).toBe("terminated");
    expect(outcome.termination).toMatchObject({ reason: "completed", version: outcome.version });
    // Same resulting state AND reason under a fresh nonce: idempotent success
    // reporting the recorded termination, with no new version.
    const again = await lifecycle(record.id, { operation: "complete", nonce: freshNonce() });
    expect(again.status).toBe(200);
    expect(signedMission(await again.text())).toMatchObject({
      state: outcome.state,
      termination: outcome.termination,
      version: outcome.version,
    });
    // Same state, different reason: a conflict, and the cause is unchanged.
    // W2 (D1441): the revocation is the record DELETE.
    const revoked = approveOnAs();
    expect(await revokeByRecord(revoked.id)).toBe(204);
    const cause = as.kernel.get(revoked.id);
    expect(cause?.termination).toMatchObject({ reason: "revoked" });
    const completed = await lifecycle(revoked.id, { operation: "complete", nonce: freshNonce() });
    expect(completed.status).toBe(409);
    expect(await completed.json()).toMatchObject({
      error: "conflict",
      error_description: "complete is not legal from terminated (revoked)",
    });
    expect(as.kernel.get(revoked.id)?.termination).toEqual(cause?.termination);
    // The base's DELETE of an ended Mission ends nothing further.
    expect(await revokeByRecord(revoked.id)).toBe(204);
    expect(as.kernel.get(revoked.id)?.termination).toEqual(cause?.termination);
    expect(as.kernel.get(revoked.id)?.version).toBe(cause?.version);
    // The nonce replay returns the stored body byte for byte.
    const replay = await lifecycle(record.id, { operation: "complete", nonce });
    expect(replay.status).toBe(200);
    expect(await replay.text()).toBe(original);
  });

  it("replays a successful request before any state-dependent check, after the state moved on", async () => {
    const record = approveOnAs();
    const nonce = freshNonce();
    const first = await lifecycle(record.id, { operation: "suspend", nonce });
    expect(first.status).toBe(200);
    const original = await first.text();
    // The Mission then moves to a terminal state, from which `suspend` is
    // illegal and re-execution would refuse.
    expect((await lifecycle(record.id, { operation: "complete", nonce: freshNonce() })).status).toBe(200);
    expect(as.kernel.get(record.id)?.termination?.reason).toBe("completed");
    const replay = await lifecycle(record.id, { operation: "suspend", nonce });
    expect(replay.status).toBe(200);
    expect(await replay.text()).toBe(original);
  });

  it("compares a retransmit on its operation members: a regenerated client assertion and another member order still replay (@spec status#idempotency)", async () => {
    const record = approveOnAs();
    const nonce = freshNonce();
    const first = await lifecycle(record.id, { operation: "suspend", nonce });
    expect(first.status).toBe(200);
    const original = await first.text();
    expect((await lifecycle(record.id, { operation: "resume", nonce: freshNonce() })).status).toBe(200);
    // The delayed retry carries a client assertion of its own (every request
    // here is authenticated by a fresh one) and orders its members
    // differently. Its operation members are the original's, so it replays
    // the original `suspend` response and does not re-suspend.
    const retry = await lifecycle(record.id, { nonce, operation: "suspend" });
    expect(retry.status).toBe(200);
    expect(await retry.text()).toBe(original);
    expect(as.kernel.get(record.id)?.state).toBe("active");
    // An operation member that differs makes it a different request.
    const divergent = await lifecycle(record.id, { operation: "suspend", nonce, reason: "another request" });
    expect(divergent.status).toBe(400);
    expect(((await divergent.json()) as { error: string }).error).toBe("invalid_request");
  });

  it("replays a retransmit whose retained response carries a validity that has passed", async () => {
    const record = approveOnAs();
    expect((await lifecycle(record.id, { operation: "suspend", nonce: freshNonce() })).status).toBe(
      200,
    );
    const nonce = freshNonce();
    const first = await lifecycle(record.id, { operation: "resume", nonce });
    expect(first.status).toBe(200);
    const original = await first.text();
    // The retained row now carries a validity that has passed, as a signed
    // envelope's does two minutes into this ten-minute window.
    as.kernel.db
      .prepare(
        `UPDATE lifecycle_responses SET response_valid_until = ?
         WHERE endpoint = ? AND principal = ? AND mission_id = ? AND nonce = ?`,
      )
      .run(Date.now() - 60_000, LIFECYCLE_ENDPOINT_KEY, "svc:console", record.id, nonce);

    // @spec status#idempotency — the NONCE WINDOW decides, not the response's
    // own validity. `resume` is legal only from `suspended`, so re-executing
    // this retransmit would answer 409 for an operation that in fact succeeded.
    const retry = await lifecycle(record.id, { operation: "resume", nonce });
    expect(retry.status).toBe(200);
    expect(await retry.text()).toBe(original);
  });

  it("refuses a divergent retry without retaining it, leaving the committed success replayable", async () => {
    const record = approveOnAs();
    const nonce = freshNonce();
    const first = await lifecycle(record.id, { operation: "suspend", nonce });
    expect(first.status).toBe(200);
    const original = await first.text();
    // The bytes were lost between the commit and their retention. The claim and
    // the committed outcome survive, under the ORIGINAL request's digest.
    loseTheResponseBytes(record.id, nonce);
    const claimed = retained(record.id, nonce);
    expect(claimed?.state).toBe("committed");

    // A DIFFERENT request reuses the nonce while the original response is still
    // owed. It is refused, and written NOWHERE: it is refused precisely because
    // a committed row with another digest holds this nonce, so it is not that
    // nonce's response.
    const divergent = await lifecycle(record.id, { operation: "resume", nonce });
    expect(divergent.status).toBe(400);
    expect(await divergent.json()).toMatchObject({ error: "invalid_request", nonce });
    const afterRefusal = retained(record.id, nonce);
    expect(afterRefusal?.state).toBe("committed");
    expect(afterRefusal?.status).toBe(200);
    expect(afterRefusal?.request_digest).toBe(claimed?.request_digest);
    expect(afterRefusal?.body).toBe("");
    // Nothing was executed either: the divergent `resume` never reached the
    // state machine, so the Mission is still suspended.
    expect(as.kernel.get(record.id)?.state).toBe("suspended");
    // And the original retransmit still replays its success.
    const retry = await lifecycle(record.id, { operation: "suspend", nonce });
    expect(retry.status).toBe(200);
    expect(signedPayload(await retry.text())).toEqual(signedPayload(original));
  });

  it("claims the containment outcome with the narrowing commit", async () => {
    const record = approveOnAs();
    const nonce = freshNonce();
    const body = {
      operation: "contain",
      nonce,
      event: {
        type: "credential-compromise",
        source: "svc:console",
        observed_at: new Date().toISOString(),
        event_id: `cpr-contain-${record.id.slice(-6)}`,
      },
      remove: [{ resource: CANONICAL_RESOURCE }],
    };
    const res = await lifecycle(record.id, body);
    expect(res.status).toBe(200);
    const original = await res.text();
    expect(JSON.parse(original)).toMatchObject({ state: "active", containment_version: 1 });
    loseTheResponseBytes(record.id, nonce);
    const retry = await lifecycle(record.id, body);
    expect(retry.status).toBe(200);
    expect(await retry.text()).toBe(original);
    // One narrowing, not two.
    expect(as.kernel.get(record.id)?.containment?.containment_version).toBe(1);
  });

  it("records a contain at the advertised endpoint as the client that authenticated, once, apart from the event's named source (D1480 KF3, reference audit policy)", async () => {
    const record = approveOnAs();
    const body = {
      operation: "contain",
      nonce: freshNonce(),
      event: {
        type: "credential-compromise",
        source: "svc:soc-analyst",
        observed_at: new Date().toISOString(),
        event_id: `cpr-attr-${record.id.slice(-6)}`,
      },
      remove: [{ resource: CANONICAL_RESOURCE }],
    };
    expect((await lifecycle(record.id, body)).status).toBe(200);
    const attributed = [
      {
        version: record.version + 1,
        operation: "contain",
        cause: "request",
        actingParty: { id: "svc:console", kind: "client" },
        committedAt: expect.any(String),
      },
    ];
    expect(as.kernel.transitionAttributions(record.id)).toEqual(attributed);
    // The retransmit replays and commits nothing, so records nothing.
    expect((await lifecycle(record.id, body)).status).toBe(200);
    expect(as.kernel.transitionAttributions(record.id)).toEqual(attributed);
  });

  it("a contain whose attribution cannot be recorded commits nothing: no narrowing, no version, no attribution; the retry commits both once (D1480 KF3)", async () => {
    const record = approveOnAs();
    const before = as.kernel.get(record.id) as MissionRecord;
    const body = (nonce: string) => ({
      operation: "contain",
      nonce,
      event: {
        type: "credential-compromise",
        source: "svc:soc-analyst",
        observed_at: new Date().toISOString(),
        event_id: `cpr-fault-${record.id.slice(-6)}`,
      },
      remove: [{ resource: CANONICAL_RESOURCE }],
    });
    as.kernel.db.exec("CREATE TEMP TRIGGER test_refuse_contain_attribution BEFORE INSERT ON mission_transition_attributions WHEN NEW.operation = 'contain' BEGIN SELECT RAISE(ABORT, 'attribution fault'); END");
    let fired = false;
    try {
      const nonce = freshNonce();
      const refused = await lifecycle(record.id, body(nonce));
      // The fault inside the narrowing's transaction is answered as the
      // server's own unavailability; the retry below shows it was the fault.
      expect({ status: refused.status, body: await refused.json() }).toEqual({
        status: 503,
        body: { error: "unavailable", error_description: "The authorization server cannot serve this request now.", nonce },
      });
      fired = true;
      expect(as.kernel.get(record.id)).toEqual(before);
      expect(as.kernel.transitionAttributions(record.id)).toEqual([]);
    } finally { as.kernel.db.exec("DROP TRIGGER test_refuse_contain_attribution"); }
    expect(fired).toBe(true);
    expect((await lifecycle(record.id, body(freshNonce()))).status).toBe(200);
    expect(as.kernel.get(record.id)?.containment?.containment_version).toBe(1);
    expect(as.kernel.transitionAttributions(record.id)).toEqual([
      {
        version: before.version + 1,
        operation: "contain",
        cause: "request",
        actingParty: { id: "svc:console", kind: "client" },
        committedAt: expect.any(String),
      },
    ]);
  });
});

/**
 * @spec control-plane#serialization, mission#lifecycle — THE EXPIRY CLOCK AND
 * THE OPERATION'S TRANSACTION.
 *
 * The expiry clock MATERIALIZES a narrowing transition wherever a lifecycle
 * request reads the record, and the operation the request then asks for may be
 * illegal from the state that commit left. Running both inside one transaction
 * makes the refusal roll the expiry back, leaving an expired Mission `active`
 * with neither its transition nor its publication. The derivation gate already
 * keeps the clock outside the counter's transaction; the lifecycle handler
 * needs the same discipline, so its own AS is built here with a lifecycle-commit
 * subscriber that witnesses the publication.
 */
describe("control-plane lifecycle expiry under a refused operation", () => {
  const EXPIRY_PORT = 14562;
  const EXPIRY_ISSUER = `http://localhost:${EXPIRY_PORT}`;
  let expiryAs: BuiltAs;
  let expiryServer: Server;
  const commits: LifecycleCommit[] = [];

  beforeAll(async () => {
    expiryAs = await buildAuthorizationServer({
      issuer: EXPIRY_ISSUER,
      allowHeadlessAdjudication: true,
      onLifecycleCommit: (commit) => commits.push(commit),
    });
    expiryServer = expiryAs.provider.listen(EXPIRY_PORT);
  });
  afterAll(() => {
    expiryServer?.close();
  });

  it("commits the expiry it discovered even when the operation it was asked for is refused", async () => {
    const record = approveOn(expiryAs, EXPIRY_ISSUER);
    // Past the ceiling without touching the clock: the expiry clock reads the
    // STORED `expires_at`, so moving that into the past is the same discovery a
    // Mission that simply ran out of time presents.
    expiryAs.kernel.db
      .prepare("UPDATE missions SET expires_at = ? WHERE id = ?")
      .run("2020-01-01T00:00:00Z", record.id);
    commits.length = 0;

    // `complete` is legal from active and suspended, and a conflict on an
    // `expired` Mission, so the request refuses on the state the expiry just committed.
    const res = await lifecycleOn(EXPIRY_ISSUER, record.id, {
      operation: "complete",
      nonce: freshNonce(),
    });
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ error: "conflict" });

    // The expiry stays committed: fail closed means a refusal never rolls back
    // a narrowing the request materialized.
    const after = expiryAs.kernel.get(record.id);
    expect(after?.termination?.reason).toBe("expired");
    expect(after?.version).toBe(record.version + 1);
    // And it was PUBLISHED: the commit subscriber saw the expired transition.
    expect(commits.map((c) => [c.state, c.termination?.reason])).toEqual([["terminated", "expired"]]);
  });

  it("compares expected_version with the version the expiry left: the caller's older version is stale, the expiry stays committed and published once (@spec status#idempotency, #250)", async () => {
    const record = approveOn(expiryAs, EXPIRY_ISSUER);
    expiryAs.kernel.db
      .prepare("UPDATE missions SET expires_at = ? WHERE id = ?")
      .run("2020-01-01T00:00:00Z", record.id);
    commits.length = 0;

    // The caller last observed the active Mission. The expiry clock advanced the
    // version before the comparison, so that observation is stale, and the
    // refusal is `stale_version`, not a conflict with the expired state.
    const nonce = freshNonce();
    const stale = await lifecycleOn(EXPIRY_ISSUER, record.id, {
      operation: "complete",
      nonce,
      expected_version: String(record.version),
    });
    expect(stale.status).toBe(409);
    expect(await stale.json()).toMatchObject({ error: "stale_version", nonce });
    const after = expiryAs.kernel.get(record.id);
    expect(after?.termination?.reason).toBe("expired");
    expect(after?.version).toBe(record.version + 1);
    expect(commits.map((c) => [c.state, c.termination?.reason, c.version])).toEqual([
      ["terminated", "expired", record.version + 1],
    ]);

    // The version the expiry left is current, so the guard passes and the
    // transition rule decides: complete is not legal from `expired`.
    const current = await lifecycleOn(EXPIRY_ISSUER, record.id, {
      operation: "complete",
      nonce: freshNonce(),
      expected_version: String(record.version + 1),
    });
    expect(current.status).toBe(409);
    expect(await current.json()).toMatchObject({ error: "conflict" });
    expect(expiryAs.kernel.get(record.id)?.version).toBe(record.version + 1);
    expect(commits).toHaveLength(1);
  });
});

/**
 * The signed half of the boundary, on a kernel with a controllable clock: a
 * recovered signed response and a retained response past its own validity.
 */
describe("control-plane retained signed responses", () => {
  let statusKey: CryptoKey;
  beforeAll(async () => {
    statusKey = (await generateKeyPair("ES256")).privateKey;
  });

  const setup = () => {
    const issuer = "https://issuer-responses.test";
    const clock = { at: new Date("2026-09-01T00:00:00Z") };
    const kernel = new MissionKernel({
      issuer,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(
        DERIVATION_POLICY.ceiling,
        ["agent"],
        ["bob"],
      ),
      statusKey,
      statusKid: "status",
      now: () => clock.at,
    });
    const record = kernel.approve({
      intent: validateMissionIntent(
        JSON.stringify({
          goal: "Read an invoice",
          target_resources: [DERIVATION_POLICY.ceiling[0].resource],
          expires_at: EXPIRES_AT,
        }),
      ),
      subject: { iss: issuer, sub: "alice" },
      approver: { iss: issuer, sub: "bob" },
      clientId: "agent",
      approvalEventId: "approval-responses",
    });
    const store = new LifecycleResponseStore(kernel.db, { now: () => clock.at });
    const key = {
      endpoint: LIFECYCLE_ENDPOINT_KEY,
      principal: "svc:close",
      missionId: record.id,
      nonce: "nonce-signed",
    };
    return { kernel, record, clock, store, key };
  };

  it("signs a recovered response over the original observation, never re-dating it", async () => {
    const { kernel, record, clock, store, key } = setup();
    try {
      const observed = kernel.statusObservation(record.id, { requester: "svc:close", nonce: key.nonce });
      store.claimInCallerTx(key, {
        requestDigest: "sha-256:req",
        status: 200,
        contentType: "application/mission-status-response+jwt",
        material: { kind: "status-observation", observation: observed as unknown as Record<string, unknown> },
        responseValidUntil: observed.exp * 1000,
      });
      // The signature and the retention were both lost; the claim survived.
      const stored = store.find(key);
      expect(stored?.state).toBe("committed");
      // State moves on, and the clock advances, before the retry arrives.
      kernel.transition(record.id, "suspend");
      clock.at = new Date(clock.at.getTime() + 20_000);
      const material = stored?.material;
      if (material?.kind !== "status-observation") throw new Error("expected an observation");
      const recovered = decodeJwt(
        await kernel.signObservation(material.observation as unknown as never),
      );
      expect(recovered.iat).toBe(observed.iat);
      expect(recovered.exp).toBe(observed.exp);
      expect(recovered.mission).toMatchObject({ state: "active", version: record.version });
      expect(recovered.nonce).toBe(key.nonce);
    } finally {
      kernel.db.close();
    }
  });

  it("replays the retained bytes of a signed envelope past its own validity, for the whole nonce window", async () => {
    const { kernel, record, clock, store, key } = setup();
    try {
      const observed = kernel.statusObservation(record.id, { requester: "svc:close", nonce: key.nonce });
      const jws = await kernel.signObservation(observed);
      store.claimInCallerTx(key, {
        requestDigest: "sha-256:req",
        status: 200,
        contentType: "application/mission-status-response+jwt",
        material: { kind: "status-observation", observation: observed as unknown as Record<string, unknown> },
        responseValidUntil: observed.exp * 1000,
      });
      store.record(key, {
        requestDigest: "sha-256:req",
        status: 200,
        contentType: "application/mission-status-response+jwt",
        body: jws,
      });
      expect(store.find(key)?.body).toBe(jws);
      // @spec status#idempotency — the envelope is valid for sixty seconds and
      // the window is ten minutes, which is exactly what the profile permits:
      // the window MUST be at least the response's validity span and MAY be
      // longer. A byte-identical retransmit at two minutes still replays the
      // ORIGINAL response. Replaying a retained acknowledgement of a completed
      // operation is not a fresh observation, and the envelope's own `exp`
      // already tells its consumer so.
      clock.at = new Date((observed.exp + 60) * 1000);
      const late = store.find(key);
      expect(late?.state).toBe("final");
      // The retained BYTES, not a re-signature: ECDSA re-signing the same
      // observation yields different bytes every time.
      expect(late?.body).toBe(jws);
      expect(late?.requestDigest).toBe("sha-256:req");
      // Past the nonce window itself the row is gone and the nonce is free.
      clock.at = new Date(clock.at.getTime() + 600_001);
      expect(store.find(key)).toBeUndefined();
    } finally {
      kernel.db.close();
    }
  });

  it("finalizes a claim only for the exchange that made it, never for a divergent retry", () => {
    const { kernel, store, key } = setup();
    try {
      // The original exchange committed and claimed the nonce; its bytes are
      // still being produced.
      store.claimInCallerTx(key, {
        requestDigest: "sha-256:original",
        status: 200,
        contentType: "application/json",
        material: { kind: "json", body: { id: key.missionId, state: "suspended", version: 2 } },
      });
      // A DIFFERENT request reuses the nonce and is refused. Its bytes must not
      // finalize the claim the original exchange made: the row belongs to the
      // digest it was claimed under.
      store.record(key, {
        requestDigest: "sha-256:divergent",
        status: 400,
        contentType: "application/json",
        body: JSON.stringify({ error: "invalid_request" }),
      });
      const held = store.find(key);
      expect(held?.state).toBe("committed");
      expect(held?.status).toBe(200);
      expect(held?.requestDigest).toBe("sha-256:original");
      expect(held?.body).toBeUndefined();
      // The original exchange still finalizes its own claim.
      store.record(key, {
        requestDigest: "sha-256:original",
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ id: key.missionId, state: "suspended", version: 2 }),
      });
      expect(store.find(key)).toMatchObject({
        state: "final",
        status: 200,
        body: JSON.stringify({ id: key.missionId, state: "suspended", version: 2 }),
      });
    } finally {
      kernel.db.close();
    }
  });

  it("raises a nonce window shorter than the response's own validity to that floor", () => {
    const { kernel, clock, key } = setup();
    try {
      // @spec status#idempotency — the window MUST be at least the validity
      // span of the response the AS would replay. The recorded
      // `response_valid_until` is that floor, never a replay cutoff: a
      // deployment configured below it would free the nonce while the response
      // it must replay is still live.
      const store = new LifecycleResponseStore(kernel.db, {
        now: () => clock.at,
        retentionSeconds: 1,
      });
      const validUntil = clock.at.getTime() + 60_000;
      store.claimInCallerTx(key, {
        requestDigest: "sha-256:floor",
        status: 200,
        contentType: "application/mission-status-response+jwt",
        material: { kind: "status-observation", observation: { mission_id: key.missionId } },
        responseValidUntil: validUntil,
      });
      // Far past the one-second retention, still inside the response's validity.
      clock.at = new Date(clock.at.getTime() + 30_000);
      expect(store.find(key)?.requestDigest).toBe("sha-256:floor");
      // Past the floor the window ends and the nonce is free again.
      clock.at = new Date(validUntil + 1);
      expect(store.find(key)).toBeUndefined();
    } finally {
      kernel.db.close();
    }
  });

  it("keeps a plain JSON outcome replayable for the whole nonce window", () => {
    const { kernel, clock, store, key } = setup();
    try {
      store.claimInCallerTx(key, {
        requestDigest: "sha-256:req",
        status: 200,
        contentType: "application/json",
        material: { kind: "json", body: { id: key.missionId, state: "terminated", termination: { reason: "revoked", terminated_at: "2026-09-01T00:00:00Z", version: 2 }, version: 2 } },
      });
      store.record(key, {
        requestDigest: "sha-256:req",
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ id: key.missionId, state: "terminated", termination: { reason: "revoked", terminated_at: "2026-09-01T00:00:00Z", version: 2 }, version: 2 }),
      });
      clock.at = new Date(clock.at.getTime() + 120_000);
      expect(store.find(key)?.state).toBe("final");
      expect(store.find(key)?.body).toBe(
        JSON.stringify({ id: key.missionId, state: "terminated", termination: { reason: "revoked", terminated_at: "2026-09-01T00:00:00Z", version: 2 }, version: 2 }),
      );
      clock.at = new Date(clock.at.getTime() + 600_001);
      expect(store.find(key)).toBeUndefined();
    } finally {
      kernel.db.close();
    }
  });
});

/**
 * @spec control-plane#serialization — the two-phase retention columns are
 * ADDITIVE, and `openStore` only ever runs `CREATE TABLE IF NOT EXISTS`, so a
 * kernel database written before them (the opt-in file-backed single-writer
 * store, reopened) is migrated in place. An untested migration on the kernel
 * database is the one thing here that can break a real file-backed deployment
 * silently, so it is exercised against a database carrying the pre-migration
 * shape rather than against a fresh store.
 */
describe("control-plane lifecycle response migration", () => {
  /** The table exactly as it stood before the claim/finalize split. */
  const LEGACY_SCHEMA = `
CREATE TABLE IF NOT EXISTS lifecycle_responses (
  endpoint TEXT NOT NULL,
  principal TEXT NOT NULL,
  mission_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  status INTEGER NOT NULL,
  content_type TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (endpoint, principal, mission_id, nonce)
) STRICT;
`;

  const JSON_BODY = JSON.stringify({ id: "msn_legacy", state: "revoked", version: 2 });
  const JWS_BODY = "eyJhbGciOiJFUzI1NiJ9.eyJsZWdhY3kiOnRydWV9.legacy-signature";
  const START = new Date("2026-09-01T00:00:00Z");

  const legacyKey = (nonce: string) => ({
    endpoint: LIFECYCLE_ENDPOINT_KEY,
    principal: "svc:legacy",
    missionId: "msn_legacy",
    nonce,
  });

  /** A file carrying the pre-migration table and two retained responses. */
  function seedLegacyFile(): { dir: string; file: string } {
    const dir = mkdtempSync(join(tmpdir(), "cp-responses-migration-"));
    const file = join(dir, "kernel.sqlite");
    const db = openStore(LEGACY_SCHEMA, { file });
    try {
      const insert = db.prepare(
        `INSERT INTO lifecycle_responses (endpoint, principal, mission_id, nonce, request_digest,
         status, content_type, body, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const at = START.getTime();
      insert.run(
        LIFECYCLE_ENDPOINT_KEY,
        "svc:legacy",
        "msn_legacy",
        "nonce-legacy-json",
        "sha-256:legacy-json",
        200,
        "application/json",
        JSON_BODY,
        at,
        at + 600_000,
      );
      insert.run(
        LIFECYCLE_ENDPOINT_KEY,
        "svc:legacy",
        "msn_legacy",
        "nonce-legacy-jws",
        "sha-256:legacy-jws",
        200,
        "application/mission-status-response+jwt",
        JWS_BODY,
        at,
        at + 600_000,
      );
    } finally {
      db.close();
    }
    return { dir, file };
  }

  const columnsOf = (db: Database): Set<string> =>
    new Set(
      (db.prepare("PRAGMA table_info(lifecycle_responses)").all() as Array<{ name: string }>).map(
        (c) => c.name,
      ),
    );

  it("migrates a pre-migration table in place and preserves every retained response", () => {
    const { dir, file } = seedLegacyFile();
    const db = openStore(LEGACY_SCHEMA, { file });
    try {
      expect(columnsOf(db).has("state")).toBe(false);
      const store = new LifecycleResponseStore(db, { now: () => START });
      // The columns arrive without rewriting the table.
      const columns = columnsOf(db);
      expect(columns.has("state")).toBe(true);
      expect(columns.has("material_json")).toBe(true);
      expect(columns.has("response_valid_until")).toBe(true);
      // No row is lost, duplicated, or re-keyed.
      expect(
        (db.prepare("SELECT COUNT(*) AS n FROM lifecycle_responses").get() as { n: number }).n,
      ).toBe(2);
      // Every legacy row keeps its committed outcome and its replay identity,
      // and reads back as a FINAL response: the bytes were already durable, so
      // the migration must never demote one to a claim awaiting finalization.
      const json = store.find(legacyKey("nonce-legacy-json"));
      expect(json).toMatchObject({
        state: "final",
        status: 200,
        contentType: "application/json",
        requestDigest: "sha-256:legacy-json",
        body: JSON_BODY,
      });
      expect(json?.material).toBeUndefined();
      const jws = store.find(legacyKey("nonce-legacy-jws"));
      expect(jws).toMatchObject({
        state: "final",
        contentType: "application/mission-status-response+jwt",
        requestDigest: "sha-256:legacy-jws",
        body: JWS_BODY,
      });
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("opens an already migrated database again as a no-op", () => {
    const { dir, file } = seedLegacyFile();
    const first = openStore(LEGACY_SCHEMA, { file });
    try {
      new LifecycleResponseStore(first, { now: () => START });
    } finally {
      first.close();
    }
    const second = openStore(LEGACY_SCHEMA, { file });
    try {
      const before = columnsOf(second);
      // The first open migrated the file, and reopening it finds the columns
      // already there rather than a table that needs migrating again.
      expect(before.has("state")).toBe(true);
      expect(before.has("material_json")).toBe(true);
      expect(before.has("response_valid_until")).toBe(true);
      // A second and third construction over the migrated file neither throws
      // nor adds a duplicate column, which is what makes the migration safe to
      // run on every boot.
      expect(() => new LifecycleResponseStore(second, { now: () => START })).not.toThrow();
      const store = new LifecycleResponseStore(second, { now: () => START });
      expect(columnsOf(second)).toEqual(before);
      expect(
        (second.prepare("SELECT COUNT(*) AS n FROM lifecycle_responses").get() as { n: number }).n,
      ).toBe(2);
      expect(store.find(legacyKey("nonce-legacy-json"))?.body).toBe(JSON_BODY);
    } finally {
      second.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("replays a migrated row and a post-migration row alike, for the whole nonce window", () => {
    const { dir, file } = seedLegacyFile();
    const clock = { at: START };
    const db = openStore(LEGACY_SCHEMA, { file });
    try {
      const store = new LifecycleResponseStore(db, { now: () => clock.at });
      // A legacy row records no response validity, and the migration must not
      // invent one: it replays for the whole nonce window it was written with,
      // then the window frees the nonce.
      clock.at = new Date(START.getTime() + 540_000);
      expect(store.find(legacyKey("nonce-legacy-jws"))).toMatchObject({ body: JWS_BODY });
      clock.at = new Date(START.getTime() + 600_001);
      expect(store.find(legacyKey("nonce-legacy-jws"))).toBeUndefined();

      // A response CLAIMED after the migration, on the same file, records its
      // own validity. @spec status#idempotency — that validity is the FLOOR the
      // window must clear, never a replay cutoff: past it the retained bytes
      // still replay, for the whole window, with the request digest retained.
      const key = legacyKey("nonce-post-migration");
      const validUntil = clock.at.getTime() + 60_000;
      store.claimInCallerTx(key, {
        requestDigest: "sha-256:post",
        status: 200,
        contentType: "application/mission-status-response+jwt",
        material: { kind: "status-observation", observation: { mission_id: "msn_legacy" } },
        responseValidUntil: validUntil,
      });
      store.record(key, {
        requestDigest: "sha-256:post",
        status: 200,
        contentType: "application/mission-status-response+jwt",
        body: JWS_BODY,
      });
      expect(store.find(key)).toMatchObject({ state: "final", body: JWS_BODY });
      clock.at = new Date(validUntil + 1);
      expect(store.find(key)).toMatchObject({
        state: "final",
        body: JWS_BODY,
        requestDigest: "sha-256:post",
      });
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
