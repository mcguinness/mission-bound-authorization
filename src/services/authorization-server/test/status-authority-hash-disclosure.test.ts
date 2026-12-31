/**
 * @spec status#mission-status-response (#1682, D795): a Mission Status
 * Response carries `mission.authority_hash` only to a caller the AS
 * authorizes for audit or correlation use, here a client the deployment
 * binds the `provenance` disclosure privilege to. The `mission_status` and
 * `mission_lifecycle` grants confer none, and neither does Join Disclosure
 * enrollment. The rule covers the signed Status read at the Mission Record
 * endpoint, here by clients other than the Mission's, and lifecycle
 * confirmations. A retransmitted confirmation replays the bytes first sent.
 * This reference deployment's disclosure policy requires the Status read
 * grant beside the privilege on every such response (D1463), a restriction
 * the Status draft permits.
 */

import type { Server } from "node:http";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { decodeJwt } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  type BuiltAs,
  buildAuthorizationServer,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_STATUS_SCOPE,
  type MissionRecord,
  validateMissionIntent,
} from "../src/index.js";
import {
  CLIENT_ASSERTION_TYPE,
  type LifecycleAnswer,
  type LifecycleTestClient,
  lifecycleClientAssertion,
  lifecycleRequest,
  newLifecycleClient,
  readAnswer,
} from "./lifecycle-endpoint.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14971;
const ISSUER = `http://localhost:${PORT}`;
const MISSION_CLIENT = "ap-agent";

let as: BuiltAs;
let server: Server;
/** Holds `mission_status` only. */
let reader: LifecycleTestClient;
/** Holds `mission_status` and `mission_lifecycle`, and no disclosure privilege. */
let operator: LifecycleTestClient;
/** Holds `mission_status`, `mission_lifecycle` and the `provenance` disclosure privilege. */
let auditor: LifecycleTestClient;
/** Holds `mission_status`, enrolled as a PDP for Join Disclosure, and no disclosure privilege. */
let enrolledPdp: LifecycleTestClient;
/** Holds `mission_lifecycle` and the `provenance` disclosure privilege, and no `mission_status`. */
let unreadAuditor: LifecycleTestClient;
let approvals = 0;

function approve(): MissionRecord {
  approvals += 1;
  return as.kernel.approve({
    intent: validateMissionIntent(
      JSON.stringify({ goal: "Read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT }),
    ),
    proposedAuthority: [{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }],
    subject: { iss: ISSUER, sub: "alice" },
    approver: { iss: ISSUER, sub: "bob" },
    clientId: MISSION_CLIENT,
    approvalEventId: `apev-authority-hash-disclosure-${approvals}`,
  });
}

const nonce = (): string => `nonce-ahd-${crypto.randomUUID()}`;

/** A signed Status read at the Mission Record endpoint naming the canonical audience, by `client`. */
async function read(client: LifecycleTestClient, missionId: string): Promise<LifecycleAnswer> {
  const issued = await fetch(`${ISSUER}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: `${ISSUER}/missions`,
      scope: "mission:read",
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await lifecycleClientAssertion(ISSUER, client, { typ: null }),
    }),
  });
  const token = (await issued.json()) as Record<string, unknown>;
  expect(issued.status, JSON.stringify(token)).toBe(200);
  const res = await fetch(`${ISSUER}/missions/${encodeURIComponent(missionId)}`, {
    headers: {
      authorization: `Bearer ${String(token.access_token)}`,
      accept: "application/mission-status-response+jwt",
      "mission-nonce": crypto.randomUUID().replaceAll("-", ""),
      "mission-audience": CANONICAL_RESOURCE,
    },
  });
  return readAnswer(res);
}

/** The signed response's `mission` object. */
function missionOf(answer: LifecycleAnswer): Record<string, unknown> {
  expect(answer.status, answer.text).toBe(200);
  return decodeJwt(answer.text).mission as Record<string, unknown>;
}

beforeAll(async () => {
  reader = await newLifecycleClient("ahd-reader");
  operator = await newLifecycleClient("ahd-operator");
  auditor = await newLifecycleClient("ahd-auditor");
  enrolledPdp = await newLifecycleClient("ahd-enrolled-pdp");
  unreadAuditor = await newLifecycleClient("ahd-unread-auditor");
  const readers = [reader, operator, auditor, enrolledPdp];
  for (const client of readers) client.metadata = { ...client.metadata, grant_types: ["client_credentials"] };
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    testClients: [...readers.map((client) => client.metadata), unreadAuditor.metadata],
    missionRecords: {
      clients: readers.map((client) => ({ id: client.clientId, scopes: ["mission:read" as const], audiences: [CANONICAL_RESOURCE] })),
      operators: [{ id: "ahd-record-operator", secret: crypto.randomUUID(), owners: [MISSION_CLIENT] }],
    },
    lifecycleClientGrants: {
      [reader.clientId]: [MISSION_STATUS_SCOPE],
      [operator.clientId]: [MISSION_STATUS_SCOPE, MISSION_LIFECYCLE_SCOPE],
      [auditor.clientId]: { grants: [MISSION_STATUS_SCOPE, MISSION_LIFECYCLE_SCOPE], disclose: ["provenance"] },
      [enrolledPdp.clientId]: [MISSION_STATUS_SCOPE],
      [unreadAuditor.clientId]: { grants: [MISSION_LIFECYCLE_SCOPE], disclose: ["provenance"] },
    },
    joinEnrollment: { [enrolledPdp.clientId]: { roles: ["pdp"], enforcementScopes: [CANONICAL_RESOURCE] } },
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

describe("authority_hash disclosure on Mission Status Responses (@spec status#mission-status-response, #1682, D795)", () => {
  it("omits authority_hash from a Status read by a client holding the read grant, or the read and lifecycle grants, without the disclosure privilege", async () => {
    const m = approve();
    for (const client of [reader, operator]) {
      const mission = missionOf(await read(client, m.id));
      expect(mission.id).toBe(m.id);
      expect(Object.hasOwn(mission, "authority_hash"), client.clientId).toBe(false);
    }
  });

  it("carries authority_hash, the Mission's committed anchor, on a Status read by a client holding the provenance privilege", async () => {
    const m = approve();
    const mission = missionOf(await read(auditor, m.id));
    expect(mission.authority_hash).toBe(m.authority_hash);
  });

  it("gives a PDP enrolled for Join Disclosure its subject and client_id but not authority_hash, absent the privilege", async () => {
    const m = approve();
    const mission = missionOf(await read(enrolledPdp, m.id));
    expect(mission.subject).toEqual({ iss: ISSUER, sub: "alice" });
    expect(mission.client_id).toBe(MISSION_CLIENT);
    expect(Object.hasOwn(mission, "authority_hash")).toBe(false);
  });

  it("omits authority_hash from a lifecycle confirmation to a client without the privilege, and its retransmit replays the same bytes", async () => {
    const m = approve();
    const members = { mission_id: m.id, operation: "suspend", nonce: nonce() };
    const first = await lifecycleRequest(ISSUER, operator, members);
    const mission = missionOf(first);
    expect(mission.state).toBe("suspended");
    expect(Object.hasOwn(mission, "authority_hash")).toBe(false);
    const replay = await lifecycleRequest(ISSUER, operator, members);
    expect(replay.status).toBe(200);
    expect(replay.text).toBe(first.text);
  });

  it("carries authority_hash on a lifecycle confirmation to a client with the privilege, and its retransmit replays the same bytes", async () => {
    const m = approve();
    const members = { mission_id: m.id, operation: "suspend", nonce: nonce() };
    const first = await lifecycleRequest(ISSUER, auditor, members);
    const mission = missionOf(first);
    expect(mission.state).toBe("suspended");
    expect(mission.authority_hash).toBe(m.authority_hash);
    const replay = await lifecycleRequest(ISSUER, auditor, members);
    expect(replay.status).toBe(200);
    expect(replay.text).toBe(first.text);
  });

  it("omits authority_hash from a lifecycle confirmation to a client holding the privilege without the Status read grant: this deployment's disclosure policy requires both, and the operation itself is authorized as before (D1463)", async () => {
    const m = approve();
    const members = { mission_id: m.id, operation: "suspend", nonce: nonce() };
    const first = await lifecycleRequest(ISSUER, unreadAuditor, members);
    const mission = missionOf(first);
    expect(mission.state).toBe("suspended");
    expect(as.kernel.get(m.id)?.state).toBe("suspended");
    expect(Object.hasOwn(mission, "authority_hash")).toBe(false);
  });

  it("refuses a configuration that names an unknown disclosure privilege", async () => {
    await expect(
      buildAuthorizationServer({
        issuer: "http://localhost:14972",
        lifecycleClientGrants: { "some-client": { grants: [MISSION_STATUS_SCOPE], disclose: ["audit"] } },
      }),
    ).rejects.toThrow(/unknown disclosure privilege audit/);
  });
});

describe("authority_hash at a lifecycle confirmation where the deployment serves no Status capability (@spec status#mission-status-response, D1463)", () => {
  const STATUS_OFF_PORT = 15960;
  const STATUS_OFF_ISSUER = `http://localhost:${STATUS_OFF_PORT}`;
  let statusOff: BuiltAs;
  let statusOffServer: Server;
  let statusOffAuditor: LifecycleTestClient;

  beforeAll(async () => {
    statusOffAuditor = await newLifecycleClient("ahd-status-off-auditor");
    statusOff = await buildAuthorizationServer({
      issuer: STATUS_OFF_ISSUER,
      capabilities: new Set(ALL_PROVIDER_CAPABILITIES.filter((c) => c !== "status")),
      testClients: [statusOffAuditor.metadata],
      lifecycleClientGrants: {
        [statusOffAuditor.clientId]: { grants: [MISSION_STATUS_SCOPE, MISSION_LIFECYCLE_SCOPE], disclose: ["provenance"] },
      },
    });
    statusOffServer = statusOff.provider.listen(STATUS_OFF_PORT);
    await new Promise<void>((r) => statusOffServer.once("listening", () => r()));
  });

  afterAll(async () => {
    await new Promise<void>((r) => statusOffServer.close(() => r()));
  });

  it("omits authority_hash from the confirmation to a client holding the mission_status grant and the provenance privilege, since the deployment's Status capability is off; the suspend itself takes effect", async () => {
    expect(statusOff.capabilities?.has("status")).toBe(false);
    const m = statusOff.kernel.approve({
      intent: validateMissionIntent(
        JSON.stringify({ goal: "Read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT }),
      ),
      proposedAuthority: [{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }],
      subject: { iss: STATUS_OFF_ISSUER, sub: "alice" },
      approver: { iss: STATUS_OFF_ISSUER, sub: "bob" },
      clientId: MISSION_CLIENT,
      approvalEventId: "apev-authority-hash-status-off",
    });
    const answer = await lifecycleRequest(STATUS_OFF_ISSUER, statusOffAuditor, { mission_id: m.id, operation: "suspend", nonce: nonce() });
    const mission = missionOf(answer);
    expect(mission.state).toBe("suspended");
    expect(statusOff.kernel.get(m.id)?.state).toBe("suspended");
    expect(Object.hasOwn(mission, "authority_hash")).toBe(false);
  });
});
