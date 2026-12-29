/**
 * @spec containment#protected-events — the issuer's protected-event ingestion
 * endpoint (the HTTP wire that drives issuer-held containment policy). A trusted
 * source reports a protected event as a COMPACT JWS; the issuer verifies the
 * signature against the resolved source IDENTITY (not the transport origin),
 * requires the source trusted FOR the reported type, and applies containment
 * DETERMINISTICALLY via kernel.containOnEvent. BOTH accepted and rejected
 * reports are recorded issuer-side (fail closed). Also covers the fixed
 * (no-longer-discarded) Containment Evidence retention and the manual
 * break-glass path. OpenFGA-free: the PDP join lives in containment-pdp-e2e.
 */

import type { Server } from "node:http";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, type SeededTrustedSource } from "@mission/demo-data";
import { type CryptoKey, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  type AuthorityEntry,
  type BuiltAs,
  buildAuthorizationServer,
  createChildMission,
  validateMissionIntent,
} from "../src/index.js";
import type { MissionRecord } from "../src/kernel/types.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14496;
const ISSUER = `http://localhost:${PORT}`;
const RESOURCE = CANONICAL_RESOURCE;
const EXPIRES_AT = FIXTURE_EXPIRES_AT;
const RULE_ID = "contain-external-comms-on-taint-v1";

let as: BuiltAs;
let server: Server;
let soc: SeededTrustedSource; // trusted for content.tainted_read (has a rule)
let harness: SeededTrustedSource; // advisory, trusted for egress.* (no rule)

const authority = (): AuthorityEntry[] => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read", "payments:remittance.send"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

const intent = (goal: string) =>
  validateMissionIntent(
    JSON.stringify({ goal, target_resources: [RESOURCE], expires_at: EXPIRES_AT }),
  );

let seq = 0;
function approve(): MissionRecord {
  seq += 1;
  return as.kernel.approve({
    intent: intent(`Pay Acme invoices ${seq}`),
    proposedAuthority: authority(),
    subject: { iss: ISSUER, sub: "alice" },
    approver: { iss: ISSUER, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-pe-${seq}`,
  });
}

function eventPayload(missionId: string, type: string, source: string, event_id: string) {
  return { type, source, observed_at: new Date().toISOString(), event_id, mission_id: missionId };
}

/** Sign a protected-event report as `src`, with optional header/key overrides. */
async function sign(
  src: SeededTrustedSource,
  payload: Record<string, unknown>,
  override?: { kid?: string; alg?: string; key?: CryptoKey },
): Promise<string> {
  const alg = override?.alg ?? src.alg;
  const key = override?.key ?? ((await importJWK(src.privateJwk, src.alg)) as CryptoKey);
  return new SignJWT(payload).setProtectedHeader({ alg, kid: override?.kid ?? src.kid }).setIssuedAt().sign(key);
}

async function post(missionId: string, jws: string): Promise<{ status: number; body: Record<string, unknown>; retryAfter?: string }> {
  const res = await fetch(`${ISSUER}/missions/${missionId}/protected-events`, {
    method: "POST",
    headers: { "content-type": "application/protected-event+jwt" },
    body: jws,
  });
  const text = await res.text();
  let body: Record<string, unknown> = {};
  try {
    body = JSON.parse(text) as Record<string, unknown>;
  } catch {
    body = { raw: text };
  }
  const retryAfter = res.headers.get("retry-after");
  return { status: res.status, body, ...(retryAfter !== null ? { retryAfter } : {}) };
}

const effectiveActions = (id: string): string[] => {
  const r = as.kernel.get(id);
  if (!r) return [];
  return as.kernel.effectiveAuthoritySet(r).flatMap((e) => e.actions);
};

describe("protected-event ingestion: JWS source verification -> deterministic containment", () => {
  beforeAll(async () => {
    as = await buildAuthorizationServer({ issuer: ISSUER, allowHeadlessAdjudication: true });
    server = as.provider.listen(PORT);
    soc = as.protectedEventSources.find((s) => s.source === "svc:soc") as SeededTrustedSource;
    harness = as.protectedEventSources.find((s) => s.source === "svc:harness-egress") as SeededTrustedSource;
    expect(soc, "svc:soc seeded from config").toBeDefined();
    expect(harness?.advisory, "svc:harness-egress is advisory").toBe(true);
  });
  afterAll(() => {
    server?.close();
  });

  it("trusted source + known type -> 200, containment applied, applied record + retained Containment Evidence", async () => {
    const m = approve();
    expect(effectiveActions(m.id)).toContain("payments:remittance.send");

    const jws = await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-applied-1"));
    const { status, body } = await post(m.id, jws);
    expect(status, JSON.stringify(body)).toBe(200);
    expect(body.containment_version).toBe(1);
    // The shipped rule is service-wide, so it declares prefix (#1463).
    expect(body.removed).toEqual([{ resource: RESOURCE, resource_match: "prefix", actions: ["payments:remittance.send"] }]);

    // The removed capability is gone from the EFFECTIVE set (PDP denial is proven
    // in the OpenFGA e2e); the approved set + hash are untouched.
    expect(effectiveActions(m.id)).not.toContain("payments:remittance.send");
    expect(effectiveActions(m.id)).toContain("payments:invoice.read");

    const joined = as.issuerEvidence.forMission(m.id);
    expect(joined.ingestion).toHaveLength(1);
    expect(joined.ingestion[0]).toMatchObject({
      kind: "ingestion",
      outcome: "applied",
      event_type: "content.tainted_read",
      source: "svc:soc",
      rule_id: RULE_ID,
      event_id: "ev-applied-1",
    });
    expect(joined.ingestion[0]?.emitter).toEqual({ id: ISSUER, role: "issuer" });
    expect(joined.ingestion[0]?.advisory).toBeUndefined();
    // The Containment Evidence contain() returned is RETAINED (previously dropped).
    expect(joined.containment).toHaveLength(1);
    expect(joined.containment[0]?.policy).toBe(RULE_ID);
    expect(joined.containment[0]?.new_containment_version).toBe(1);
    // D1480 KF3 (reference audit policy): the narrowing is attributed to the
    // event's verified source, with the commit that narrowed.
    expect(as.kernel.transitionAttributions(m.id)).toEqual([
      {
        version: (as.kernel.get(m.id) as MissionRecord).version,
        operation: "contain",
        cause: "request",
        actingParty: { id: "svc:soc", kind: "event-source" },
        committedAt: expect.any(String),
      },
    ]);
    expect(as.kernel.get(m.id)?.version).toBe(m.version + 1);
  });

  it("a fault outside the named refusals is answered 503 with Retry-After and records no rejection; the same event_id, once the fault clears, narrows the Mission once; an unknown Mission is still refused 404 unknown_mission (D1482)", async () => {
    const m = approve();
    const event = eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-fault-retry-1");
    // The containment commit fails and rolls back.
    as.kernel.db.exec(
      "CREATE TEMP TRIGGER test_refuse_event_containment BEFORE UPDATE OF containment_json ON missions BEGIN SELECT RAISE(ABORT, 'kernel store unavailable'); END",
    );
    try {
      expect(await post(m.id, await sign(soc, event))).toEqual({
        status: 503,
        body: { error: "temporarily_unavailable" },
        retryAfter: "5",
      });
    } finally {
      as.kernel.db.exec("DROP TRIGGER test_refuse_event_containment");
    }
    expect(as.kernel.get(m.id)?.version).toBe(m.version);
    expect(as.issuerEvidence.forMission(m.id)).toEqual({ ingestion: [], containment: [] });
    const retry = await post(m.id, await sign(soc, event));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.containment_version).toBe(1);
    expect(effectiveActions(m.id)).not.toContain("payments:remittance.send");
    expect(as.kernel.get(m.id)?.version).toBe(m.version + 1);
    const joined = as.issuerEvidence.forMission(m.id);
    expect(joined.ingestion.map((r) => [r.outcome, r.event_id])).toEqual([["applied", "ev-fault-retry-1"]]);
    expect(joined.containment.map((e) => [e.prior_containment_version, e.new_containment_version])).toEqual([[0, 1]]);

    const unknown = "msn_no_such_mission_d1482";
    expect(await post(unknown, await sign(soc, eventPayload(unknown, "content.tainted_read", "svc:soc", "ev-unknown-1")))).toEqual({
      status: 404,
      body: { error: "protected_event_rejected", rejection_reason: "unknown_mission" },
    });
    expect(as.issuerEvidence.forMission(unknown).ingestion.map((r) => r.rejection_reason)).toEqual(["unknown_mission"]);
  });

  it("a fault narrowing a Child Mission rolls back the parent's narrowing too, answered 503; the same event_id, once the fault clears, narrows parent and child once (D1482)", async () => {
    const m = approve();
    const child = createChildMission(as.kernel, {
      parentId: m.id,
      intent: intent("Send Acme remittances"),
      proposedAuthority: authority(),
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    }).child;
    const parentBefore = as.kernel.get(m.id) as MissionRecord;
    const childBefore = as.kernel.get(child.id) as MissionRecord;
    expect(effectiveActions(child.id)).toContain("payments:remittance.send");
    const event = eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-child-fault-1");
    as.kernel.db.exec(
      `CREATE TEMP TRIGGER test_refuse_child_containment BEFORE UPDATE OF containment_json ON missions WHEN NEW.id = '${child.id}' BEGIN SELECT RAISE(ABORT, 'kernel store unavailable'); END`,
    );
    try {
      expect(await post(m.id, await sign(soc, event))).toEqual({
        status: 503,
        body: { error: "temporarily_unavailable" },
        retryAfter: "5",
      });
    } finally {
      as.kernel.db.exec("DROP TRIGGER test_refuse_child_containment");
    }
    expect(as.kernel.get(m.id)).toEqual(parentBefore);
    expect(as.kernel.get(child.id)).toEqual(childBefore);
    expect(as.kernel.transitionAttributions(m.id)).toEqual([]);
    expect(as.issuerEvidence.forMission(m.id)).toEqual({ ingestion: [], containment: [] });
    const retry = await post(m.id, await sign(soc, event));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.containment_version).toBe(1);
    for (const id of [m.id, child.id]) expect(effectiveActions(id)).not.toContain("payments:remittance.send");
    expect(as.kernel.get(m.id)?.version).toBe(parentBefore.version + 1);
    expect(as.kernel.get(child.id)?.containment?.containment_version).toBe(1);
    expect(as.issuerEvidence.forMission(m.id).containment.map((e) => [e.prior_containment_version, e.new_containment_version])).toEqual([[0, 1]]);
  });

  it("a Child Mission whose own lifecycle cannot be read refuses the parent's narrowing 503, never skipped as ended; the same event_id, once the child reads again, narrows parent and child once (D1482, D1484)", async () => {
    const m = approve();
    const child = createChildMission(as.kernel, {
      parentId: m.id,
      intent: intent("Send Acme remittances"),
      proposedAuthority: authority(),
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    }).child;
    const parentBefore = as.kernel.get(m.id) as MissionRecord;
    const event = eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-unreadable-child-1");
    const setChild = (state: string, termination: string | null) =>
      as.kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, child.id);
    setChild("terminated", "{not json");
    try {
      expect(await post(m.id, await sign(soc, event))).toEqual({
        status: 503,
        body: { error: "temporarily_unavailable" },
        retryAfter: "5",
      });
      expect(as.kernel.get(m.id)).toEqual(parentBefore);
      expect(as.kernel.db.prepare("SELECT containment_json, version FROM missions WHERE id = ?").get(child.id)).toEqual({
        containment_json: null,
        version: child.version,
      });
      expect(as.issuerEvidence.forMission(m.id)).toEqual({ ingestion: [], containment: [] });
    } finally {
      setChild("active", null);
    }
    const retry = await post(m.id, await sign(soc, event));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    for (const id of [m.id, child.id]) expect(effectiveActions(id)).not.toContain("payments:remittance.send");
    expect(as.kernel.get(child.id)?.containment?.containment_version).toBe(1);
  });

  it("a grandchild behind a readable child, reached by the narrowing while it cannot be read, refuses the protected event 503 with nothing committed or retained at any level; the same event_id, once it reads again, narrows parent, child and grandchild exactly once, and a repeat commits nothing (D1486)", async () => {
    const m = approve();
    const descend = (parentId: string) =>
      createChildMission(as.kernel, {
        parentId,
        intent: intent("Send Acme remittances"),
        proposedAuthority: authority(),
        childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
      }).child;
    const child = descend(m.id);
    const grandchild = descend(child.id);
    const ids = [m.id, child.id, grandchild.id];
    const rows = () =>
      ids.map(
        (id) =>
          as.kernel.db.prepare("SELECT state, termination_json, containment_json, version FROM missions WHERE id = ?").get(id) as {
            version: number;
          },
      );
    const setGrandchild = (state: string, termination: string | null) =>
      as.kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, grandchild.id);
    const event = eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-unreadable-grandchild-1");
    const before = rows();
    setGrandchild("terminated", "{not json");
    try {
      expect(await post(m.id, await sign(soc, event))).toEqual({
        status: 503,
        body: { error: "temporarily_unavailable" },
        retryAfter: "5",
      });
    } finally {
      setGrandchild("active", null);
    }
    expect(rows()).toEqual(before);
    expect(as.issuerEvidence.forMission(m.id)).toEqual({ ingestion: [], containment: [] });

    const retry = await post(m.id, await sign(soc, event));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.containment_version).toBe(1);
    const after = rows();
    for (const [i, id] of ids.entries()) {
      expect(after[i]?.version, id).toBe((before[i]?.version as number) + 1);
      expect(as.kernel.get(id)?.containment?.containment_version, id).toBe(1);
      expect(effectiveActions(id), id).not.toContain("payments:remittance.send");
    }
    expect(as.issuerEvidence.forMission(m.id).containment.map((e) => [e.prior_containment_version, e.new_containment_version])).toEqual([[0, 1]]);

    const repeat = await post(m.id, await sign(soc, event));
    expect(repeat.status, JSON.stringify(repeat.body)).toBe(200);
    expect(rows()).toEqual(after);
    // The repeat commits no second transition: one attributed narrowing, and
    // no evidence of a containment change beyond the first.
    expect(as.kernel.transitionAttributions(m.id)).toHaveLength(1);
    expect(
      as.issuerEvidence
        .forMission(m.id)
        .containment.filter((e) => e.new_containment_version > e.prior_containment_version)
        .map((e) => [e.prior_containment_version, e.new_containment_version]),
    ).toEqual([[0, 1]]);
  });

  it("a protected event for a Mission past its expires_at is refused 409 mission_terminal, and the expired transition discovering it committed stands (D1482)", async () => {
    const m = approve();
    as.kernel.db.prepare("UPDATE missions SET expires_at = ? WHERE id = ?").run(new Date(Date.now() - 1000).toISOString(), m.id);
    const { status, body } = await post(m.id, await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-expired-1")));
    expect(status, JSON.stringify(body)).toBe(409);
    expect(body.rejection_reason).toBe("mission_terminal");
    expect(as.kernel.get(m.id)).toMatchObject({ state: "terminated", termination: { reason: "expired" } });
  });

  it("a protected event whose containment cannot be attributed changes nothing on the Mission: no narrowing, no version, no attribution; the retry commits both once (D1480 KF3)", async () => {
    const m = approve();
    const before = as.kernel.get(m.id) as MissionRecord;
    as.kernel.db.exec("CREATE TEMP TRIGGER test_refuse_event_contain_attribution BEFORE INSERT ON mission_transition_attributions WHEN NEW.operation = 'contain' BEGIN SELECT RAISE(ABORT, 'attribution fault'); END");
    try {
      const refused = await post(m.id, await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-attr-fault-1")));
      // D1482: a fault outside the named refusals is the AS's, answered 503.
      expect(refused).toEqual({ status: 503, body: { error: "temporarily_unavailable" }, retryAfter: "5" });
    } finally { as.kernel.db.exec("DROP TRIGGER test_refuse_event_contain_attribution"); }
    expect(as.kernel.get(m.id)).toEqual(before);
    expect(as.kernel.transitionAttributions(m.id)).toEqual([]);
    const retry = await post(m.id, await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-attr-fault-1")));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.containment_version).toBe(1);
    expect(as.kernel.transitionAttributions(m.id)).toEqual([
      {
        version: before.version + 1,
        operation: "contain",
        cause: "request",
        actingParty: { id: "svc:soc", kind: "event-source" },
        committedAt: expect.any(String),
      },
    ]);
  });

  it("authenticated event, unknown event_type -> 422, no version bump, rejected record (advisory stamped)", async () => {
    const m = approve();
    const before = as.kernel.get(m.id)?.version;
    // harness-egress is TRUSTED for egress.destination_unlisted, but NO policy
    // rule maps it -> reject-and-record (422), NO containment, NO version bump.
    const jws = await sign(harness, eventPayload(m.id, "egress.destination_unlisted", "svc:harness-egress", "ev-422-1"));
    const { status, body } = await post(m.id, jws);
    expect(status, JSON.stringify(body)).toBe(422);
    expect(body.rejection_reason).toBe("unknown_event_type");
    expect(as.kernel.get(m.id)?.version).toBe(before);
    expect(as.kernel.get(m.id)?.containment).toBeUndefined();

    const rec = as.issuerEvidence.forMission(m.id).ingestion;
    expect(rec).toHaveLength(1);
    expect(rec[0]).toMatchObject({ outcome: "rejected", rejection_reason: "unknown_event_type", advisory: true });
    expect(as.issuerEvidence.forMission(m.id).containment).toHaveLength(0);

    // The event type is decided before the Mission is read or written: for a
    // Mission past its expires_at, nothing commits; for an unknown Mission,
    // the refusal is 422 all the same.
    const lapsed = approve();
    as.kernel.db.prepare("UPDATE missions SET expires_at = ? WHERE id = ?").run(new Date(Date.now() - 1000).toISOString(), lapsed.id);
    const untouched = as.kernel.get(lapsed.id);
    const refused = await post(lapsed.id, await sign(harness, eventPayload(lapsed.id, "egress.destination_unlisted", "svc:harness-egress", "ev-422-lapsed")));
    expect(refused.status, JSON.stringify(refused.body)).toBe(422);
    expect(as.kernel.get(lapsed.id)).toEqual(untouched);
    const unknown = "msn_no_such_mission_422";
    const other = await post(unknown, await sign(harness, eventPayload(unknown, "egress.destination_unlisted", "svc:harness-egress", "ev-422-unknown")));
    expect(other.status, JSON.stringify(other.body)).toBe(422);
    expect(other.body.rejection_reason).toBe("unknown_event_type");
  });

  it("unknown event_type from a NON-advisory source -> 422, rejected record with advisory absent", async () => {
    const m = approve();
    const before = as.kernel.get(m.id)?.version;
    // svc:soc is trusted for content.integrity_alert (a class it reports) but NO
    // rule maps it -> 422, proving the 422 path is independent of advisory.
    const jws = await sign(soc, eventPayload(m.id, "content.integrity_alert", "svc:soc", "ev-422-nonadv-1"));
    const { status, body } = await post(m.id, jws);
    expect(status, JSON.stringify(body)).toBe(422);
    expect(body.rejection_reason).toBe("unknown_event_type");
    expect(as.kernel.get(m.id)?.version).toBe(before);
    const rec = as.issuerEvidence.forMission(m.id).ingestion[0];
    expect(rec?.outcome).toBe("rejected");
    expect(rec?.advisory).toBeUndefined(); // non-advisory source -> no advisory stamp
  });

  it("bad signature -> 403 + rejected record", async () => {
    const m = approve();
    const wrong = (await generateKeyPair("ES256", { extractable: true })).privateKey;
    // Claim source svc:soc + its kid, but sign with a DIFFERENT key.
    const jws = await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-badsig-1"), { key: wrong });
    const { status, body } = await post(m.id, jws);
    expect(status).toBe(403);
    expect(body.rejection_reason).toBe("bad_signature");
    expect(as.kernel.get(m.id)?.containment).toBeUndefined();
    expect(as.issuerEvidence.forMission(m.id).ingestion[0]?.rejection_reason).toBe("bad_signature");
  });

  it("unknown source -> 403 + rejected record", async () => {
    const m = approve();
    // A validly-structured JWS whose payload claims an unregistered source.
    const jws = await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:evil", "ev-unk-src-1"));
    const { status, body } = await post(m.id, jws);
    expect(status).toBe(403);
    expect(body.rejection_reason).toBe("unknown_source");
    expect(as.issuerEvidence.forMission(m.id).ingestion[0]?.source).toBe("svc:evil");
  });

  it("source not trusted for that event_type -> 403 + rejected record", async () => {
    const m = approve();
    // svc:soc is trusted only for content.tainted_read.
    const jws = await sign(soc, eventPayload(m.id, "content.some_other_thing", "svc:soc", "ev-nottrusted-1"));
    const { status, body } = await post(m.id, jws);
    expect(status).toBe(403);
    expect(body.rejection_reason).toBe("source_not_trusted_for_type");
    expect(as.kernel.get(m.id)?.containment).toBeUndefined();
  });

  it("mission_id mismatch -> 403 + rejected record", async () => {
    const m = approve();
    // Verified payload claims a DIFFERENT mission than the :id path segment.
    const jws = await sign(soc, eventPayload("msn-other", "content.tainted_read", "svc:soc", "ev-mismatch-1"));
    const { status, body } = await post(m.id, jws);
    expect(status).toBe(403);
    expect(body.rejection_reason).toBe("mission_mismatch");
    expect(as.kernel.get(m.id)?.containment).toBeUndefined();
  });

  it("duplicate event_id -> idempotent (single containment, one committed event)", async () => {
    const m = approve();
    const jws = await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-dup-1"));
    const first = await post(m.id, jws);
    expect(first.status).toBe(200);
    expect(first.body.containment_version).toBe(1);
    // Re-sign the SAME event_id (fresh signature, same idempotency key).
    const jws2 = await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-dup-1"));
    const second = await post(m.id, jws2);
    expect(second.status).toBe(200);
    expect(second.body.containment_version).toBe(1); // no second bump
    expect(as.kernel.get(m.id)?.containment?.containment_version).toBe(1);
    expect(as.kernel.get(m.id)?.containment?.events).toHaveLength(1);
    // The repeat commits nothing, so it records no second attribution (D1480 KF3).
    expect(as.kernel.transitionAttributions(m.id)).toMatchObject([
      { version: m.version + 1, operation: "contain", actingParty: { id: "svc:soc", kind: "event-source" } },
    ]);
    expect(as.kernel.transitionAttributions(m.id)).toHaveLength(1);
  });

  it("terminal mission -> 409 + rejected record (known type resolves a rule, then contain refuses)", async () => {
    const m = approve();
    as.kernel.transition(m.id, "revoke");
    const jws = await sign(soc, eventPayload(m.id, "content.tainted_read", "svc:soc", "ev-terminal-1"));
    const { status, body } = await post(m.id, jws);
    expect(status).toBe(409);
    expect(body.rejection_reason).toBe("mission_terminal");
    expect(as.issuerEvidence.forMission(m.id).ingestion[0]?.rejection_reason).toBe("mission_terminal");
  });

  it("manual break-glass contain (lifecycle endpoint) still works and retains Containment Evidence (policy manual)", async () => {
    const m = approve();
    const res = await fetch(`${ISSUER}/missions/${m.id}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify({
        operation: "contain",
        nonce: crypto.randomUUID(),
        event: {
          type: "manual_review",
          source: "svc:soc-analyst",
          observed_at: new Date().toISOString(),
          event_id: "ev-manual-1",
        },
        remove: [{ resource: RESOURCE, actions: ["payments:remittance.send"] }],
      }),
    });
    expect(res.status).toBe(200);
    expect(effectiveActions(m.id)).not.toContain("payments:remittance.send");
    const retained = as.issuerEvidence.forMission(m.id).containment;
    expect(retained).toHaveLength(1);
    expect(retained[0]?.policy).toBe("manual"); // break-glass, not a rule_id
    // D1480 KF3: a manual contain is attributed to the authenticated caller,
    // not to the unverified `source` its body names.
    expect(as.kernel.transitionAttributions(m.id)).toEqual([
      {
        version: m.version + 1,
        operation: "contain",
        cause: "request",
        actingParty: { id: "svc:console", kind: "service-principal" },
        committedAt: expect.any(String),
      },
    ]);
  });
});
