/**
 * @spec status#idempotency, status#lifecycle-processing, status#mission-status-response
 * (D1466): a Lifecycle retransmit replays the original response unchanged,
 * and only to a caller whose authorization NOW covers everything that response
 * discloses. The request digest is not changed: the idempotency comparison
 * excludes authentication. A caller of the same principal (the nonce key)
 * that cannot receive the original response, here a token without the Status
 * read whose confirmation would carry no `authority_hash`, is refused with the
 * not-found response, which retains nothing: the original response and the
 * nonce's reservation stay, and the token that obtained it, another of the
 * same grants and a broader one each receive exactly those bytes. The
 * operation executes once. A row that recorded no disclosure is read from its
 * own retained response.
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

afterAll(() => controlledClock.restore());

const STATUS_TYPE = "application/mission-status-response+jwt";
/** One principal, four tokens: the nonce key is the principal, the grants are the token's. */
const PRINCIPAL = "svc:replay-operator";
const READING = "replay-reading-token";
const READING_TOO = "replay-reading-token-2";
const NARROW = "replay-narrow-token";
const BROAD = "replay-broad-token";

let h: SwitchedAs;

beforeAll(async () => {
  h = await startAs(["lifecycle-extended", "status"], {
    missionRecords: {
      clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
      operators: [{ id: "replay-record-operator", secret: randomUUID(), owners: ["ap-agent"] }],
    },
    serviceTokenPrincipals: {
      [READING]: { principal_id: PRINCIPAL, scopes: [MISSION_LIFECYCLE_SCOPE, MISSION_STATUS_SCOPE] },
      [READING_TOO]: { principal_id: PRINCIPAL, scopes: [MISSION_LIFECYCLE_SCOPE, MISSION_STATUS_SCOPE] },
      [NARROW]: { principal_id: PRINCIPAL, scopes: [MISSION_LIFECYCLE_SCOPE] },
      [BROAD]: {
        principal_id: PRINCIPAL,
        scopes: [MISSION_LIFECYCLE_SCOPE, MISSION_STATUS_SCOPE, MISSION_RESUME_SCOPE, MISSION_DISCHARGE_SCOPE],
      },
    },
    // The principal's disclosure privilege: a confirmation to a caller holding
    // the Status read carries `authority_hash` (D1463).
    lifecycleClientGrants: { [PRINCIPAL]: { grants: [MISSION_STATUS_SCOPE], disclose: ["provenance"] } } as never,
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

/** One transmission of `members` at the development Lifecycle route under `token`. */
async function transmit(token: string, id: string, members: Json): Promise<{ status: number; type: string; text: string }> {
  const res = await fetch(`${h.issuer}/missions/${encodeURIComponent(id)}/lifecycle`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": token },
    body: JSON.stringify(members),
  });
  return { status: res.status, type: res.headers.get("content-type") ?? "", text: await res.text() };
}

const notFound = (nonce: string) => ({ error: "not_found", error_description: "Mission reference is not found or not visible.", nonce });

describe("a Lifecycle retransmit replays the original response only to a caller authorized now for its disclosure (@spec status#idempotency, status#lifecycle-processing, D1466)", () => {
  it("replays a confirmation carrying authority_hash byte for byte to the token that obtained it, another of the same grants and a broader one, and refuses it not_found to a token of the same principal without the Status read, retaining nothing; the Mission transitions once", async () => {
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

    for (const token of [READING, READING_TOO, BROAD]) {
      const again = await transmit(token, m.id, members);
      expect(again.status, token).toBe(200);
      expect(again.type, token).toBe(STATUS_TYPE);
      expect(again.text, token).toBe(first.text);
    }
    // The refusal changed nothing, and no retransmit executed the operation again.
    expect(h.as.kernel.get(m.id)).toEqual(committed);
  });

  it("replays a confirmation without authority_hash, obtained by a token without the Status read, unchanged to a broader token, which receives no authority_hash", async () => {
    const m = mission();
    const members = { operation: "suspend", nonce: randomUUID() };
    const first = await transmit(NARROW, m.id, members);
    expect(first.status, first.text).toBe(200);
    expect(decodeJwt(first.text).mission as Json).not.toHaveProperty("authority_hash");
    const committed = structuredClone(h.as.kernel.get(m.id));
    for (const token of [BROAD, READING, NARROW]) {
      const again = await transmit(token, m.id, members);
      expect(again.status, token).toBe(200);
      expect(again.text, token).toBe(first.text);
    }
    expect(h.as.kernel.get(m.id)).toEqual(committed);
  });

  it("reads the disclosure of a row that recorded none from its own retained response: the token without the Status read is refused, and the token that obtained it replays", async () => {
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
