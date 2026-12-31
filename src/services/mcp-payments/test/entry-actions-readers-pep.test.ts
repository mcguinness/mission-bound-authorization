/**
 * @spec runtime#input-authority, mission#other-types (D1497 round 2, item 6):
 * an approved Mission may hold another type's entry naming no action (its
 * class declared at the Mission Issuer, RFC 9396 Section 2.2), so the PDP
 * and the payments PEP read a Mission view holding one. Each reader of an
 * entry's `actions` reads such an entry fail closed: it authorizes no named
 * action, and it never throws.
 *
 * - The PDP's authority match: an entry of a type it does not recognize at
 *   the operation target, naming no action, is an entry whose semantics it
 *   cannot evaluate, so the action is denied `unsupported_authorization_type`;
 *   an entry of the recognized type naming no action matches nothing, so the
 *   action is denied `out_of_authority`.
 * - The PEP's list scope and member-fact readers, its action-approval
 *   challenge and its `insufficient_authorization` hint read an entry naming
 *   no action as holding none of the operation's action.
 *
 * Cross-component: the PEP over a decision point. `fga` is a stub that always
 * permits, so this file never skips. A controlled clock (D1091).
 */

import { randomUUID } from "node:crypto";
import { pinnedToCurrentContract } from "@mission/demo-data";
import type { EvaluationRequest, Fga, MissionView } from "@mission/pdp";
import { RESOURCE_POLICY_PERMITS_ALL_FIXTURE } from "@mission/pdp/test-support";
import { decodeJwt, generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  CANONICAL_RESOURCE,
  createEphemeralEvidenceKeys,
  EvidenceStore,
  McpPaymentsServer,
  openEphemeralWriteReservationStore,
  PaymentsStore,
  Pep,
  type TokenFacts,
} from "../src/index.js";
import { ALL_ACTIONS_CREDENTIAL } from "./credential-fixtures.js";

const ISSUER = "https://as.test";
const EVIDENCE_KEYS = createEphemeralEvidenceKeys({ resourcePolicy: RESOURCE_POLICY_PERMITS_ALL_FIXTURE });
const alwaysAllowFga = { checkWithContext: async () => true } as unknown as Fga;
const idem = (): string => `idem_${randomUUID()}`;
// date-literal: controlled-clock
const CLOCK_MS = Date.parse("2026-11-02T12:00:00Z");
const rsTxn = await generateKeyPair("ES256", { extractable: true });

beforeAll(() => {
  vi.useFakeTimers({ toFake: ["Date"], shouldAdvanceTime: true });
  vi.setSystemTime(CLOCK_MS);
});

afterAll(() => {
  vi.useRealTimers();
});

/** Another type's entry at the payments resource naming no action: `actions` absent. */
const DECLARED = { type: "https://x.example/types/declared-voucher", resource: CANONICAL_RESOURCE };
/** The recognized type at the payments resource naming no action: `actions` absent (never approved; a malformed view). */
const RECOGNIZED_NO_ACTION = { type: "mission_resource_access", resource: CANONICAL_RESOURCE };
const entry = (actions: string[], constraints: Record<string, unknown> = { vendors: ["acme"] }) =>
  pinnedToCurrentContract({ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions, constraints });

const missionOf = (id: string, authority_set: unknown[]): MissionView =>
  ({
    id,
    issuer: ISSUER,
    state: "active",
    version: 1,
    authority_hash: `sha-256:${id}`,
    authority_set,
    subject: { iss: ISSUER, sub: "alice" },
    client_id: "ap-agent",
  }) as MissionView;

const tokenFor = (m: MissionView): TokenFacts => ({
  sub: "alice",
  clientId: "ap-agent",
  mission: { id: m.id, issuer: m.issuer, authority_hash: m.authority_hash },
  missionClaim: {
    id: m.id,
    issuer: m.issuer,
    authority_hash: m.authority_hash,
    expires_at: "2100-01-01T00:00:00Z", // date-literal: controlled-clock
    approval_basis: { type: "direct" },
  } as NonNullable<TokenFacts["missionClaim"]>,
  cnfJkt: "jkt-1",
  credentialAuthority: ALL_ACTIONS_CREDENTIAL,
});

function harness(view: MissionView) {
  const payments = new PaymentsStore();
  payments.seed(
    [
      { id: "acme", name: "Acme", status: "approved" },
      { id: "globex", name: "Globex", status: "approved" },
    ],
    [
      { id: "inv-1", vendor_id: "acme", amount: "125.00", currency: "USD", payee_account: "acct-acme", status: "payable" },
      { id: "inv-3", vendor_id: "globex", amount: "50.00", currency: "USD", payee_account: "acct-globex", status: "payable" },
    ],
  );
  const decided: EvaluationRequest[] = [];
  const pep = new Pep({
    decide: (req, o) => {
      decided.push(req);
      return EVIDENCE_KEYS.decide(req, o);
    },
    payments,
    evidence: new EvidenceStore(EVIDENCE_KEYS.signing, EVIDENCE_KEYS.resolver),
    fga: alwaysAllowFga,
    modelId: "model-entry-actions",
    loadView: (ref) =>
      ref.id === view.id && ref.issuer === view.issuer
        ? { view, observation: { state: view.state, version: view.version, mode: "fresh", freshness_at: new Date().toISOString() } }
        : undefined,
    instanceEpoch: "epoch-entry-actions",
    challengeSigner: { sign: rsTxn.privateKey, kid: "rs-txn", asIssuer: ISSUER },
  });
  return { pep, decided };
}

/** What a call did: its result's relevant members, or the error it threw. */
async function outcomeOf<T>(fn: () => Promise<T>): Promise<{ returned: T } | { threw: string }> {
  try {
    return { returned: await fn() };
  } catch (e) {
    return { threw: `${(e as Error).name}: ${(e as Error).message}` };
  }
}

describe("a Mission view holding an entry naming no action is read fail closed by the PDP and the payments PEP (@spec runtime#input-authority, mission#other-types, D1497 round 2)", () => {
  it("the PDP denies an action no recognized entry names unsupported_authorization_type where another type's entry naming no action is at the target, and out_of_authority where none is", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, set] of [
      ["declared at the target", [entry(["payments:invoice.read"]), DECLARED]],
      ["declared elsewhere", [entry(["payments:invoice.read"]), { ...DECLARED, resource: "https://vouchers.example/api" }]],
    ] as const) {
      const m = missionOf(`msn_pdp_${label.replace(/ /g, "_")}`, [...set]);
      const { pep } = harness(m);
      const res = await outcomeOf(() => pep.enforce("execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: idem() }, tokenFor(m)));
      outcomes[label] = "returned" in res ? { permitted: res.returned.permitted, denial_reason: res.returned.denial_reason } : res;
    }
    expect(outcomes).toEqual({
      "declared at the target": { permitted: false, denial_reason: "unsupported_authorization_type" },
      "declared elsewhere": { permitted: false, denial_reason: "out_of_authority" },
    });
  });

  it("the list scope and member-fact readers skip an entry naming no action at the target: the list is decided on the recognized entry naming the action, narrowed to its vendors", async () => {
    // The entry naming no action comes first, so a reader that took it would scope the list by it.
    const m = missionOf("msn_list", [DECLARED, entry(["payments:invoice.list"])]);
    const { pep, decided } = harness(m);
    const res = await outcomeOf(() => pep.enforce("list_invoices", { idempotency_key: idem() }, tokenFor(m)));
    expect(
      "returned" in res ? { permitted: res.returned.permitted, denial_reason: res.returned.denial_reason, vendor_scope: res.returned.list_vendor_scope } : res,
    ).toEqual({
      permitted: true,
      denial_reason: undefined,
      vendor_scope: ["acme"],
    });
    expect(decided).toHaveLength(1);
  });

  it("the member-fact reader skips an entry naming no action at the target that carries a member-fact bound: a list decided on the recognized entry naming the action, which has no such bound, carries no members", async () => {
    // Only the entry naming no action carries a bound whose input is a member fact (tenant).
    const m = missionOf("msn_members", [{ ...DECLARED, constraints: { tenant: "payments-demo" } }, entry(["payments:invoice.list"])]);
    const { pep, decided } = harness(m);
    const res = await outcomeOf(() => pep.enforce("list_invoices", { idempotency_key: idem() }, tokenFor(m)));
    expect(
      "returned" in res
        ? { permitted: res.returned.permitted, denial_reason: res.returned.denial_reason, carriesMembers: JSON.stringify(decided).includes('"members"') }
        : res,
    ).toEqual({ permitted: true, denial_reason: undefined, carriesMembers: false });
    expect(decided).toHaveLength(1);
  });

  it("the action-approval challenge carries only the entry naming the gated action, never an entry naming no action at the target", async () => {
    const m = missionOf("msn_challenge", [DECLARED, entry(["payments:payment.schedule"], { vendors: ["acme"], requires_action_approval: true })]);
    const { pep } = harness(m);
    const res = await outcomeOf(() =>
      pep.enforce("schedule_payment", { invoice_id: "inv-1", idempotency_key: idem() }, tokenFor(m), undefined, { acceptTxnChallenge: true }),
    );
    if (!("returned" in res)) {
      expect(res).toEqual({ returned: "a challenge" });
      return;
    }
    expect([res.returned.permitted, res.returned.denial_reason]).toEqual([false, "approval_required"]);
    const challenge = res.returned.challenge?.transaction_challenge;
    const details = challenge ? (decodeJwt(challenge).authorization_details as Array<{ type: string; resource: string; actions?: string[] }>) : undefined;
    expect(details?.map((d) => [d.type, d.actions])).toEqual([["mission_resource_access", ["payments:payment.schedule"]]]);
  });

  it("an entry of the recognized type naming no action matches no action: out_of_authority, with the insufficient_authorization hint for the action it does not hold", async () => {
    const m = missionOf("msn_hint", [entry(["payments:invoice.read"]), RECOGNIZED_NO_ACTION]);
    const { pep } = harness(m);
    const res = await outcomeOf(() => pep.enforce("execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: idem() }, tokenFor(m)));
    if (!("returned" in res)) {
      expect(res).toEqual({ returned: "a denial" });
      return;
    }
    const hint = (res.returned as { insufficient_authorization?: { authorization_remediation: string } }).insufficient_authorization;
    const proposed = hint
      ? (JSON.parse(Buffer.from(hint.authorization_remediation, "base64url").toString("utf8")) as { authorization_details: unknown[] }).authorization_details
      : undefined;
    expect({ permitted: res.returned.permitted, denial_reason: res.returned.denial_reason, proposed }).toEqual({
      permitted: false,
      denial_reason: "out_of_authority",
      proposed: [{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:payment.execute"] }],
    });
  });

  it("an entry of the recognized type naming no action, pinned to the current contract and bounded to the invoice's vendor, matches no action: the action it would otherwise cover is denied out_of_authority, never permitted on it", async () => {
    // The entry is otherwise one that would authorize the action, so only its missing actions keep it from matching.
    const { actions: _dropped, ...pinnedNoAction } = entry(["payments:invoice.read"]);
    const m = missionOf("msn_pinned", [entry(["payments:vendor.read"]), pinnedNoAction]);
    const { pep } = harness(m);
    const res = await outcomeOf(() => pep.enforce("get_invoice", { invoice_id: "inv-1", idempotency_key: idem() }, tokenFor(m)));
    expect("returned" in res ? { permitted: res.returned.permitted, denial_reason: res.returned.denial_reason } : res).toEqual({
      permitted: false,
      denial_reason: "out_of_authority",
    });
  });

  it("an entry of the recognized type naming no action beside one naming the action: the action is decided on the latter and permitted", async () => {
    const m = missionOf("msn_beside", [entry(["payments:invoice.read"]), RECOGNIZED_NO_ACTION]);
    const { pep } = harness(m);
    const res = await outcomeOf(() => pep.enforce("get_invoice", { invoice_id: "inv-1", idempotency_key: idem() }, tokenFor(m)));
    expect("returned" in res ? { permitted: res.returned.permitted, denial_reason: res.returned.denial_reason } : res).toEqual({
      permitted: true,
      denial_reason: undefined,
    });
  });
});

describe("the Mission-scoped tool listing reads an entry naming no action fail closed (@spec runtime#input-authority, mission#other-types, D1497 round 2, D1498 item 4)", () => {
  /** The server over `view`, its tool listing the reader under test; FGA is never reached by toolsList. */
  const serverOver = (view: MissionView) => {
    const { pep } = harness(view);
    const loadView = (ref: { id: string; issuer: string }) =>
      ref.id === view.id && ref.issuer === view.issuer
        ? { view, observation: { state: view.state, version: view.version, mode: "fresh" as const, freshness_at: new Date().toISOString() } }
        : undefined;
    return new McpPaymentsServer({
      writeReservations: openEphemeralWriteReservationStore({ owner: "mcp-payments-pep" }),
      pep,
      payments: new PaymentsStore(),
      loadView,
      jwks: { keys: [] },
      keyRoles: { accessToken: [], attenuationRoot: [], transactionToken: [] },
      issuer: ISSUER,
    });
  };

  it("lists exactly the tools of the actions an entry names: another type's entry naming no action, and entries whose actions are a string or hold a non-string element, list none, not the execute tools their elements spell", () => {
    const m = missionOf("msn_tools", [
      entry(["payments:invoice.read"]),
      DECLARED,
      { ...DECLARED, actions: "payments:payment.execute" },
      { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: [42, "payments:payment.execute"] },
    ]);
    expect(serverOver(m).toolsList(tokenFor(m)).map((t) => t.name)).toEqual(["get_invoice"]);
  });
});
