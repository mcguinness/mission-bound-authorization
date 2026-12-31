/**
 * @spec authority-server#join-assertion-request, authority-server#join-disclosure,
 * mission-base#subset condition 3 (Stage 4 W4-1, D1494): the Mission's
 * enforcement scope at the Join Assertion endpoint, read as Mission Status
 * scopes its entries. An entry of a deployment-defined type applies to an
 * enrolled scope only where its registration places it (its `locations`, or
 * its `resource` where its type keys it by `resource`), and an entry a
 * containment narrowing removed from the effective Authority Set reaches no
 * scope. Both decide the `audience` (PDP role) and the visibility set.
 *
 * The service runs directly over each assembly's kernel, its caller
 * authentication stubbed, so the enrollment read is the only check in
 * question. The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { CANONICAL_RESOURCE, TOPOLOGY } from "@mission/demo-data";
import { decodeJwt } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  type ActingToken,
  buildAuthorizationServer,
  type BuiltAs,
  JoinAssertionService,
  type JoinEnrollment,
  type MissionKernel,
  validateMissionIntent,
} from "../src/index.js";
import { PAY, payEntry, paymentType } from "./payment-type.helper.js";
import { approvedMission, type Json, PAY_AGENT, type PayHarness, payAssembly, payServers, RS_A, RS_B } from "./registered-type-as.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

type JoinAssertionAnswer = Awaited<ReturnType<JoinAssertionService["handle"]>>;

const VOUCHER = "https://x.example/types/voucher";
/** A deployment-defined type whose definition admits any entry. It defines no applicability by `resource`. */
const voucher = { metadata: { description: "A voucher (W4-1 test type) whose definition admits any entry" }, validate: () => undefined };
const KEYED = "https://x.example/types/keyed-voucher";
/** The same, keyed by `resource`: an entry without `locations` applies to the audience its `resource` names. */
const keyed = { ...voucher, resourceKeyed: true };
/** The `//` base of RS_A. */
const BASE = "https://pay-a.example/";

/** Names RS_A, but its type defines no applicability by `resource`: it applies nowhere. */
const BY_RESOURCE: Json = { type: VOUCHER, resource: RS_A, actions: ["pay"] };
/** Keyed by `resource`, under a prefix containing RS_A: a registration defines no prefix, so it applies nowhere. */
const KEYED_PREFIX: Json = { type: KEYED, resource: BASE, resource_match: "prefix", actions: ["pay"] };
/** Keyed by `resource`, naming RS_A: it applies at RS_A. */
const KEYED_RESOURCE: Json = { type: KEYED, resource: RS_A, actions: ["pay"] };
/** The payment type, keyed by `locations` and carrying no `resource`: it applies at RS_B. */
const PAY_AT_B = payEntry(RS_B, 50000);

/** PDPs and PEPs, each enrolled for one scope. */
const PDP_A = "w4-1-pdp-a";
const PDP_B = "w4-1-pdp-b";
const PEP_A = "w4-1-pep-a";
const PEP_B = "w4-1-pep-b";
const PLAIN = TOPOLOGY.resources.plainRs;
const PDP_PAYMENTS = "w4-1-pdp-payments";
const PDP_PLAIN = "w4-1-pdp-plain";
const PEP_PLAIN = "w4-1-pep-plain";
const ENROLLMENT: Record<string, JoinEnrollment> = {
  [PDP_A]: { roles: ["pdp"], enforcementScopes: [RS_A] },
  [PDP_B]: { roles: ["pdp"], enforcementScopes: [RS_B] },
  [PEP_A]: { roles: ["pep"], enforcementScopes: [RS_A] },
  [PEP_B]: { roles: ["pep"], enforcementScopes: [RS_B] },
  [PDP_PAYMENTS]: { roles: ["pdp"], enforcementScopes: [CANONICAL_RESOURCE] },
  [PDP_PLAIN]: { roles: ["pdp"], enforcementScopes: [PLAIN] },
  [PEP_PLAIN]: { roles: ["pep"], enforcementScopes: [PLAIN] },
};

/** The acting tokens the double's AS knows. Each joins as the Mission's own client. */
const tokens = new Map<string, ActingToken>();
function actingToken(): string {
  const token = `w4-1-token-${crypto.randomUUID()}`;
  tokens.set(token, {
    issuer: "https://estate.example",
    subject: "u-1001",
    clientId: "estate-bot",
    exp: Math.floor(Date.now() / 1000) + 3600,
    cnf: { jkt: `jkt-${token.slice(-8)}` },
  });
  return token;
}

/** One request from `caller` for `audience`, on a fresh service over `kernel`. */
async function mint(kernel: MissionKernel, issuer: string, missionId: string, audience: string, caller: string): Promise<JoinAssertionAnswer> {
  const service = new JoinAssertionService({
    issuer,
    kernel,
    enrollment: (clientId) => (Object.hasOwn(ENROLLMENT, clientId) ? ENROLLMENT[clientId] : undefined),
    authenticate: async () => ({ ok: true, clientId: caller }),
    deployment: {
      async establishActingToken(form) {
        const known = "accessToken" in form ? tokens.get(form.accessToken) : undefined;
        return known ? { ok: true, token: known } : { ok: false, reason: "inactive" };
      },
      evaluateJoin: (token, mission) => (token.subject === "u-1001" ? { clientId: mission.client_id, disposition: "client" } : undefined),
    },
  });
  return service.handle(JSON.stringify({ mission_id: missionId, audience, access_token: actingToken() }), "application/json", "");
}

/** The join evidence events the kernel's store retains for one Mission and audience. */
const eventsFor = (kernel: MissionKernel, missionId: string, audience: string) =>
  kernel.joinEvidence.all().filter((r) => r.event.mission.id === missionId && r.event.audience === audience);

/** Refused join_failed for the audience, returning no assertion and recording no event for it. */
function expectRefused(answer: JoinAssertionAnswer, kernel: MissionKernel, missionId: string, audience: string, label: string): void {
  expect(answer.status, `${label}: ${JSON.stringify(answer.body)}`).toBe(403);
  expect(answer.body, label).toEqual({ error: "join_failed", error_description: "the audience names no PDP enrolled for the Mission's enforcement scope" });
  expect(eventsFor(kernel, missionId, audience), label).toHaveLength(0);
}

function expectMinted(answer: JoinAssertionAnswer, audience: string, label: string): void {
  expect(answer.status, `${label}: ${JSON.stringify(answer.body)}`).toBe(200);
  expect(decodeJwt(answer.body.assertion as string).aud, label).toBe(audience);
}

function expectNotFound(answer: JoinAssertionAnswer, label: string): void {
  expect(answer.status, `${label}: ${JSON.stringify(answer.body)}`).toBe(404);
  expect(answer.body, label).toEqual({ error: "not_found", error_description: "Mission reference is not found or not visible." });
}

let h: PayHarness;
let plain: BuiltAs;

beforeAll(async () => {
  h = await payAssembly({
    types: { [PAY]: paymentType(), [VOUCHER]: voucher, [KEYED]: keyed } as never,
    ceiling: [BY_RESOURCE, KEYED_PREFIX, KEYED_RESOURCE],
    classification: [
      { type: VOUCHER, resource: BASE, cross_domain: false, actions: { pay: "consequential_write" } },
      { type: KEYED, resource: BASE, cross_domain: false, actions: { pay: "consequential_write" } },
    ],
  });
  plain = await buildAuthorizationServer({ issuer: "https://w4-1-plain.example" });
});

afterAll(async () => {
  for (const s of payServers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

describe("Join Assertion enrollment reads a deployment-defined entry by its registration (@spec authority-server#join-assertion-request, mission-base#subset condition 3, Stage 4 W4-1)", () => {
  it("mints for no PDP enrolled at a resource an entry names where its registration does not place the entry: one of a type not keyed by resource, and one under a prefix", async () => {
    for (const [label, entry] of [
      ["a type not keyed by resource, naming RS_A", BY_RESOURCE],
      ["a keyed type, under a prefix containing RS_A", KEYED_PREFIX],
    ] as const) {
      const { missionId } = await approvedMission(h, [entry], RS_A);
      // The Mission holds the entry, as approved.
      expect(h.as.kernel.currentRecord(missionId)?.authority_set, label).toEqual([entry]);
      // The caller is the Mission's own client, so visibility does not turn on the entry.
      expectRefused(await mint(h.as.kernel, h.issuer, missionId, PDP_A, PAY_AGENT), h.as.kernel, missionId, PDP_A, label);
    }
  });

  it("mints for a PDP enrolled where the registration places the entry: a keyed entry at the resource it names, and an entry at a location it names, and for no PDP elsewhere", async () => {
    const keyedMission = (await approvedMission(h, [KEYED_RESOURCE], RS_A)).missionId;
    expectMinted(await mint(h.as.kernel, h.issuer, keyedMission, PDP_A, PAY_AGENT), PDP_A, "keyed, at RS_A");
    expectRefused(await mint(h.as.kernel, h.issuer, keyedMission, PDP_B, PAY_AGENT), h.as.kernel, keyedMission, PDP_B, "keyed, at RS_B");

    const paidMission = (await approvedMission(h, [PAY_AT_B], RS_B)).missionId;
    expect(h.as.kernel.currentRecord(paidMission)?.authority_set).toEqual([PAY_AT_B]);
    expectMinted(await mint(h.as.kernel, h.issuer, paidMission, PDP_B, PAY_AGENT), PDP_B, "located at RS_B, at RS_B");
    expectRefused(await mint(h.as.kernel, h.issuer, paidMission, PDP_A, PAY_AGENT), h.as.kernel, paidMission, PDP_A, "located at RS_B, at RS_A");
  });

  it("answers a caller enrolled only where no entry applies under its registration not_found, and admits one enrolled where an entry applies", async () => {
    const unplaced = (await approvedMission(h, [BY_RESOURCE], RS_A)).missionId;
    expectNotFound(await mint(h.as.kernel, h.issuer, unplaced, PDP_A, PEP_A), "a PEP at RS_A, for an entry placed nowhere");
    const paidMission = (await approvedMission(h, [PAY_AT_B], RS_B)).missionId;
    expectMinted(await mint(h.as.kernel, h.issuer, paidMission, PDP_B, PEP_B), PDP_B, "a PEP at RS_B, for an entry located at RS_B");
    expectNotFound(await mint(h.as.kernel, h.issuer, paidMission, PDP_A, PEP_A), "a PEP at RS_A, for an entry located at RS_B");
  });
});

describe("Join Assertion enrollment reads the effective Authority Set (@spec authority-server#join-assertion-request, containment#containment, Stage 4 W4-1)", () => {
  /** A Mission holding a payments read and a reports read, each at its own resource. */
  function approveTwo(eventId: string) {
    return plain.kernel.approve({
      intent: validateMissionIntent(
        JSON.stringify({ goal: "Read invoices and reports", target_resources: [CANONICAL_RESOURCE, PLAIN], expires_at: FIXTURE_EXPIRES_AT }),
      ),
      proposedAuthority: [
        { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
        { type: "mission_resource_access", resource: PLAIN, actions: ["reports:report.read"] },
      ],
      subject: { iss: plain.issuer, sub: "alice" },
      approver: { iss: plain.issuer, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: eventId,
    });
  }
  const contain = (missionId: string) =>
    plain.kernel.contain(missionId, {
      event: { type: "anomaly.detected", source: "svc:soc", observed_at: new Date().toISOString(), event_id: `evt-${missionId}` },
      remove: [{ resource: PLAIN }],
    });

  it("mints for no PDP enrolled only at the resource of an entry containment removed, and still mints at the resource of the entry that remains", async () => {
    const contained = approveTwo("apev-w4-1-contained-audience");
    // Before containment, the reports PDP is enrolled for the Mission's scope.
    expectMinted(await mint(plain.kernel, plain.issuer, contained.id, PDP_PLAIN, "ap-agent"), PDP_PLAIN, "the reports PDP, before containment");
    expect(eventsFor(plain.kernel, contained.id, PDP_PLAIN)).toHaveLength(1);
    const { record } = contain(contained.id);
    // The approved set and its anchor are unchanged; the effective set has lost the reports read.
    expect(record.authority_set).toEqual(contained.authority_set);
    expect(plain.kernel.effectiveAuthoritySet(record).map((e) => e.resource)).toEqual([CANONICAL_RESOURCE]);
    const refused = await mint(plain.kernel, plain.issuer, contained.id, PDP_PLAIN, "ap-agent");
    expect(refused.status, JSON.stringify(refused.body)).toBe(403);
    expect(refused.body).toEqual({ error: "join_failed", error_description: "the audience names no PDP enrolled for the Mission's enforcement scope" });
    // No event beyond the one minted before containment.
    expect(eventsFor(plain.kernel, contained.id, PDP_PLAIN)).toHaveLength(1);
    expectMinted(await mint(plain.kernel, plain.issuer, contained.id, PDP_PAYMENTS, "ap-agent"), PDP_PAYMENTS, "the payments PDP, after containment");
  });

  it("answers a caller enrolled only at the resource of an entry containment removed not_found", async () => {
    const m = approveTwo("apev-w4-1-contained-visibility");
    expectMinted(await mint(plain.kernel, plain.issuer, m.id, PDP_PAYMENTS, PEP_PLAIN), PDP_PAYMENTS, "the reports PEP, before containment");
    contain(m.id);
    expectNotFound(await mint(plain.kernel, plain.issuer, m.id, PDP_PAYMENTS, PEP_PLAIN), "the reports PEP, after containment");
  });
});
