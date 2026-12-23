/**
 * @spec status#idempotency, status#lifecycle-processing, status#mission-status-response
 * (D1466): a Lifecycle retransmit replays the original response unchanged,
 * and only to a caller whose authorization NOW covers everything that response
 * discloses. The request digest is not changed: the idempotency comparison
 * excludes authentication. One registered client (the nonce key) whose grants
 * change between its transmissions: while it cannot receive the original
 * response, here holding no Status read so that its confirmation would carry
 * no `authority_hash`, it is refused with the not-found response, which
 * retains nothing: the original response and the nonce's reservation stay, and
 * with the grants it obtained the response under, or broader ones, it receives
 * exactly those bytes, under a fresh client assertion each time. The operation
 * executes once. A row that recorded no disclosure is read from its own
 * retained response. A record-policy deployment serves no development
 * Lifecycle route (D1468), so every transmission is at the advertised endpoint.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { randomUUID } from "node:crypto";
import { decodeJwt } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  MISSION_DISCHARGE_SCOPE,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_RESUME_SCOPE,
  MISSION_STATUS_SCOPE,
  type MissionRecord,
} from "../src/index.js";
import { AUDIENCE, type Json, type SwitchedAs, startAs } from "./capability-switch.helper.js";
import { type LifecycleTestClient, lifecycleAt, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

afterAll(() => controlledClock.restore());

const STATUS_TYPE = "application/mission-status-response+jwt";
/** The one client: the nonce key is its identifier, the grants are those it holds at each transmission. */
const PRINCIPAL = "svc:replay-operator";
/** The Lifecycle grant and the Status read. */
const READING = [MISSION_LIFECYCLE_SCOPE, MISSION_STATUS_SCOPE];
/** The Lifecycle grant alone. */
const NARROW = [MISSION_LIFECYCLE_SCOPE];
/** Broader than the reading grants. */
const BROAD = [MISSION_LIFECYCLE_SCOPE, MISSION_STATUS_SCOPE, MISSION_RESUME_SCOPE, MISSION_DISCHARGE_SCOPE];
/**
 * The client's configuration: its grants, set by each transmission, and its
 * disclosure privilege, so a confirmation to it while it holds the Status read
 * carries `authority_hash` (D1463).
 */
const CONFIG: { grants: string[]; disclose: string[] } = { grants: [...READING], disclose: ["provenance"] };

let h: SwitchedAs;
let client: LifecycleTestClient;

beforeAll(async () => {
  client = await newLifecycleClient(PRINCIPAL);
  h = await startAs(["lifecycle-extended", "status"], {
    missionRecords: {
      clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
      operators: [{ id: "replay-record-operator", secret: randomUUID(), owners: ["ap-agent"] }],
    },
    testClients: [client.metadata],
    lifecycleClientGrants: { [PRINCIPAL]: CONFIG } as never,
  });
});

afterAll(async () => {
  await h?.close();
});

/** An active Mission of `ap-agent`, approved in the kernel store. */
function mission(): MissionRecord {
  return h.as.kernel.approve({
    intent: {
      goal: "Read the quarterly reports",
      target_resources: [AUDIENCE],
      expires_at: new Date(Date.now() + 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    },
    subject: { iss: h.issuer, sub: "alice" },
    approver: { iss: h.issuer, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-replay-${randomUUID()}`,
  });
}

/** One transmission of `members` at the Lifecycle endpoint by the client, holding `grants`. */
async function transmit(grants: readonly string[], id: string, members: Json): Promise<{ status: number; type: string; text: string }> {
  CONFIG.grants.splice(0, CONFIG.grants.length, ...grants);
  const res = await lifecycleAt(h.issuer, client, id, members);
  return { status: res.status, type: res.headers.get("content-type") ?? "", text: await res.text() };
}

const notFound = (nonce: string) => ({ error: "not_found", error_description: "Mission reference is not found or not visible.", nonce });

describe("a Lifecycle retransmit replays the original response only to a caller authorized now for its disclosure (@spec status#idempotency, status#lifecycle-processing, D1466)", () => {
  it("replays a confirmation carrying authority_hash byte for byte to the client holding the grants it obtained it under, and broader ones, and refuses it not_found while the client holds no Status read, retaining nothing; the Mission transitions once", async () => {
    const m = mission();
    const members = { operation: "suspend", nonce: randomUUID() };
    const first = await transmit(READING, m.id, members);
    expect(first.status, first.text).toBe(200);
    expect(first.type).toBe(STATUS_TYPE);
    expect((decodeJwt(first.text).mission as Json).authority_hash).toEqual(expect.any(String));
    const committed = structuredClone(h.as.kernel.get(m.id));
    expect(committed?.state).toBe("suspended");

    const narrow = await transmit(NARROW, m.id, members);
    expect(narrow.status, narrow.text).toBe(404);
    expect(JSON.parse(narrow.text)).toEqual(notFound(members.nonce));

    for (const grants of [READING, BROAD]) {
      const again = await transmit(grants, m.id, members);
      expect(again.status, String(grants)).toBe(200);
      expect(again.type, String(grants)).toBe(STATUS_TYPE);
      expect(again.text, String(grants)).toBe(first.text);
    }
    // The refusal changed nothing, and no retransmit executed the operation again.
    expect(h.as.kernel.get(m.id)).toEqual(committed);
  });

  it("replays a confirmation without authority_hash, obtained while the client held no Status read, unchanged after its grants broaden, so it receives no authority_hash", async () => {
    const m = mission();
    const members = { operation: "suspend", nonce: randomUUID() };
    const first = await transmit(NARROW, m.id, members);
    expect(first.status, first.text).toBe(200);
    expect(decodeJwt(first.text).mission as Json).not.toHaveProperty("authority_hash");
    const committed = structuredClone(h.as.kernel.get(m.id));
    for (const grants of [BROAD, READING, NARROW]) {
      const again = await transmit(grants, m.id, members);
      expect(again.status, String(grants)).toBe(200);
      expect(again.text, String(grants)).toBe(first.text);
    }
    expect(h.as.kernel.get(m.id)).toEqual(committed);
  });

  it("reads the disclosure of a row that recorded none from its own retained response: the client is refused while it holds no Status read, and replays with the grants it obtained the response under", async () => {
    const m = mission();
    const members = { operation: "suspend", nonce: randomUUID() };
    const first = await transmit(READING, m.id, members);
    expect(first.status, first.text).toBe(200);
    expect((decodeJwt(first.text).mission as Json).authority_hash).toEqual(expect.any(String));
    // As a row retained before the disclosure was recorded.
    const cleared = h.as.kernel.db
      .prepare("UPDATE lifecycle_responses SET disclosure_json = NULL WHERE mission_id = ? AND nonce = ?")
      .run(m.id, members.nonce);
    expect(cleared.changes).toBe(1);
    const narrow = await transmit(NARROW, m.id, members);
    expect(narrow.status, narrow.text).toBe(404);
    expect(JSON.parse(narrow.text)).toEqual(notFound(members.nonce));
    const again = await transmit(READING, m.id, members);
    expect(again.status).toBe(200);
    expect(again.text).toBe(first.text);
  });
});
