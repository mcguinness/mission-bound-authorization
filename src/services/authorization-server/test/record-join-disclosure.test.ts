/**
 * @spec authority-server#join-disclosure, status#mission-status-response (W2
 * route retirement slice 2, D1441 A): Join Disclosure on the signed Mission
 * Status read at the Mission Record endpoint.
 *
 * A reader enrolled in the PDP role for the requested enforcement scope reads
 * the Mission's `subject` and `client_id`, with every audience-scoped entry's
 * recorded `delegation`; every other reader reads neither member, and its
 * response is the observation the kernel signs for it. Enrollment is the
 * AS's `joinEnrollment`, keyed by the endpoint token's client, each enrollee
 * with its roles and enforcement scopes; only the PDP role discloses. Each
 * reader is another client than the Mission's, authorized by the Status read
 * policy (D1441 A), and names audiences its record grant lists.
 */
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type BuiltAs, buildAuthorizationServer, MISSION_STATUS_SCOPE, type MissionRecord, validateMissionIntent } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { CLIENT_ASSERTION_TYPE, type LifecycleTestClient, lifecycleClientAssertion, newLifecycleClient } from "./lifecycle-endpoint.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

/** A fixed kernel clock, so two observations of one Mission carry the same `iat`, `exp` and `fresh_until`. */
const NOW = new Date("2026-10-19T12:00:00Z");
const OTHER_SCOPE = "https://other.example/api";
const SIGNED = "application/mission-status-response+jwt";

type Json = Record<string, unknown>;

const clients: Record<"pdp" | "reader" | "pepOnly" | "both" | "inherited", LifecycleTestClient> = {} as never;
let as: BuiltAs;
let server: Server;
let issuer = "";

beforeAll(async () => {
  const ids = { pdp: "join-pdp", reader: "join-status-reader", pepOnly: "join-pep", both: "join-pep-and-pdp", inherited: "constructor" } as const;
  for (const [key, id] of Object.entries(ids) as Array<[keyof typeof clients, string]>) {
    const client = await newLifecycleClient(id);
    client.metadata = { ...client.metadata, grant_types: ["client_credentials"] };
    clients[key] = client;
  }
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const all = Object.values(clients);
  as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    now: () => NOW,
    testClients: all.map((c) => c.metadata),
    lifecycleClientGrants: Object.fromEntries(all.map((c) => [c.clientId, [MISSION_STATUS_SCOPE]])),
    joinEnrollment: {
      [clients.pdp.clientId]: { roles: ["pdp"], enforcementScopes: [CANONICAL_RESOURCE] },
      [clients.pepOnly.clientId]: { roles: ["pep"], enforcementScopes: [CANONICAL_RESOURCE] },
      [clients.both.clientId]: { roles: ["pep", "pdp"], enforcementScopes: [CANONICAL_RESOURCE] },
    },
    missionRecords: {
      clients: all.map((c) => ({ id: c.clientId, scopes: ["mission:read"] as "mission:read"[], audiences: [CANONICAL_RESOURCE, OTHER_SCOPE] })),
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
    },
  });
  server.on("request", as.provider.callback());
});

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
});

/** A Mission for alice under ap-agent, its one entry delegable as recorded. */
function approve(): MissionRecord {
  return as.kernel.approve({
    intent: validateMissionIntent(JSON.stringify({ goal: "Read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT })),
    proposedAuthority: [
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: ["payments:invoice.read"],
        constraints: { vendors: ["acme"] },
        delegation: { max_depth: 1, allowed_delegates: [{ sub_profile: "ai_agent" }] },
      },
    ],
    subject: { iss: issuer, sub: "alice" },
    approver: { iss: issuer, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-record-join-${crypto.randomUUID()}`,
  });
}

const tokens = new Map<string, string>();
async function token(client: LifecycleTestClient): Promise<string> {
  const held = tokens.get(client.clientId);
  if (held) return held;
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: `${issuer}/missions`,
      scope: "mission:read",
      client_assertion: await lifecycleClientAssertion(issuer, client, { typ: null }),
      client_assertion_type: CLIENT_ASSERTION_TYPE,
    }),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  const bearer = `Bearer ${String(body.access_token)}`;
  tokens.set(client.clientId, bearer);
  return bearer;
}

/** A signed read with the given nonce, naming `audience` when given. */
async function status(missionId: string, client: LifecycleTestClient, audience?: string, nonce = crypto.randomUUID().replaceAll("-", "")): Promise<{ code: number; jws: string }> {
  const res = await fetch(`${issuer}/missions/${encodeURIComponent(missionId)}`, {
    headers: { authorization: await token(client), accept: SIGNED, "mission-nonce": nonce, ...(audience !== undefined ? { "mission-audience": audience } : {}) },
  });
  return { code: res.status, jws: await res.text() };
}

const missionOf = (jws: string) => (decodeJwt(jws) as { mission: Json }).mission;

describe("Join Disclosure on the signed Status read at the Mission Record endpoint (@spec authority-server#join-disclosure, W2 slice 2, D1441 A)", () => {
  it("discloses to an enrollee holding the PDP role, alone or with the PEP role, and to no enrollee holding the PEP role alone", async () => {
    const record = approve();
    for (const [label, client, discloses] of [
      ["the PDP role", clients.pdp, true],
      ["both roles", clients.both, true],
      ["the PEP role alone", clients.pepOnly, false],
    ] as const) {
      const read = await status(record.id, client, CANONICAL_RESOURCE);
      expect(read.code, `${label} ${read.jws}`).toBe(200);
      const mission = missionOf(read.jws);
      if (discloses) {
        expect(mission.subject, label).toEqual({ iss: issuer, sub: "alice" });
        expect(mission.client_id, label).toBe("ap-agent");
      } else {
        expect("subject" in mission, label).toBe(false);
        expect("client_id" in mission, label).toBe(false);
      }
    }
  });

  it("discloses subject, client_id and each entry's recorded delegation to a PDP enrolled for the requested enforcement scope, and nothing else beside the envelope sub", async () => {
    const record = approve();
    const recorded = record.authority_set[0]?.delegation;
    expect(recorded).toBeDefined();
    const nonce = crypto.randomUUID().replaceAll("-", "");
    const enrolled = await status(record.id, clients.pdp, CANONICAL_RESOURCE, nonce);
    expect(enrolled.code, enrolled.jws).toBe(200);
    const payload = decodeJwt(enrolled.jws) as { mission: Json; authorization_details: Json[]; sub?: string };
    expect(payload.mission.subject).toEqual({ iss: issuer, sub: "alice" });
    expect(payload.mission.client_id).toBe("ap-agent");
    expect(payload.authorization_details.length).toBeGreaterThan(0);
    for (const entry of payload.authorization_details) expect(entry.delegation).toEqual(recorded);
    expect(payload.sub).toBe(clients.pdp.clientId);
    const other = await status(record.id, clients.reader, CANONICAL_RESOURCE, nonce);
    const { subject: _subject, client_id: _clientId, ...rest } = payload.mission;
    expect({ ...payload, mission: rest, sub: clients.reader.clientId }).toEqual(decodeJwt(other.jws));
  });

  it("includes neither member for any other reader: one enrolled for nothing, the enrolled PDP for another scope or for no scope, an inherited-name client", async () => {
    const record = approve();
    const cases: Array<[string, LifecycleTestClient, string | undefined]> = [
      ["not enrolled", clients.reader, CANONICAL_RESOURCE],
      ["enrolled for another scope", clients.pdp, OTHER_SCOPE],
      ["enrolled, no scope named", clients.pdp, undefined],
      ["inherited client name", clients.inherited, CANONICAL_RESOURCE],
    ];
    for (const [label, client, audience] of cases) {
      const res = await status(record.id, client, audience);
      expect(res.code, `${label} ${res.jws}`).toBe(200);
      const mission = missionOf(res.jws);
      expect(mission.id, label).toBe(record.id);
      expect("subject" in mission, label).toBe(false);
      expect("client_id" in mission, label).toBe(false);
    }
  });

  it("serves a reader not enrolled the observation the kernel signs for that reader without Join Disclosure, byte for byte", async () => {
    const record = approve();
    const nonce = crypto.randomUUID().replaceAll("-", "");
    const served = await status(record.id, clients.reader, CANONICAL_RESOURCE, nonce);
    expect(served.code, served.jws).toBe(200);
    const id = clients.reader.clientId;
    const unchanged = await as.kernel.signedStatus(record.id, { audience: CANONICAL_RESOURCE, requester: id, caller: id, nonce });
    expect(served.jws.split(".").slice(0, 2)).toEqual(unchanged.split(".").slice(0, 2));
    expect(decodeProtectedHeader(served.jws).typ).toBe("mission-status-response+jwt");
  });
});
