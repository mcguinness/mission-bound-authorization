/**
 * @spec mission#approval-authentication, mission-template#prohibited-classes,
 * progressive#fresh-approval, mission#other-types (D1497 qualification 2, item
 * 4): one classifier for an entry, with three outcomes. An entry naming
 * actions is classified per action through the approval-authentication
 * floor's classification. An entry of another type naming no action takes
 * the class the deployment declares for that type at that resource
 * (`entry_class`, AS-owned configuration in `config/approval-floor.json`,
 * refused for `mission_resource_access`): the Template and Progressive drafts
 * admit "an equivalent declared classification", and RFC 9396 Section 2.2
 * lets a type define its own members. Anything else is unclassifiable and
 * refused wherever classification is required.
 *
 * A declared entry is eligible where its class allows: approved (the floor
 * reads its class, D37 reads it as a write only for a write class) and
 * dispatched (refused `dispatch_prohibited_class` only for a prohibited class
 * or cross-domain authority). The same type with no declaration is refused at
 * each site. Three fail-open traps are pinned: the dispatch prohibited check
 * matching action names, the action loop after the no-action guard, and an
 * action-name write list.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
  APPROVAL_FLOOR,
  type ApprovalFloorPolicy,
  AUTHORITY_SOURCES,
  CANONICAL_RESOURCE,
  DEMO_DISPATCH_POLICIES,
  DERIVATION_POLICY,
  DEV_SERVICE_TOKEN,
  DISPATCH_PROHIBITED_ACTIONS,
  loadApprovalFloor,
} from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import {
  type AuthorityEntry,
  buildAuthorizationServer,
  type BuiltAs,
  createTemplate,
  type DeploymentDefinedTypes,
  DispatchError,
  dispatchFromTemplate,
  MissionKernel,
  TemplateStore,
  validateMissionIntent,
} from "../src/index.js";
import { classifyEntry, evaluateApprovalFloor, isWriteBearing } from "../src/kernel/approval-floor.js";
import { type DrawdownAdjudicationInputs, decideDrawdown } from "../src/kernel/progressive.js";
import { publishedProhibitedPredicateMapping } from "../src/kernel/standing-payment.js";
import { templateGovernanceGate } from "../src/kernel/template-approval-record.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { PAY, paymentType } from "./payment-type.helper.js";
import { decide, type Json, type PayHarness, payAssembly, payServers, RS_A, RS_B } from "./registered-type-as.helper.js";

/** A deployment-defined type whose definition admits an entry naming no action, keyed by `resource`. */
const VOUCHER = "https://x.example/types/declared-voucher";
/** The same definition, registered, with no declared class anywhere. */
const UNDECLARED = "https://x.example/types/undeclared-voucher";
const keyed = { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true };
const TYPES: DeploymentDefinedTypes = { [VOUCHER]: keyed, [UNDECLARED]: keyed } as never;

const R_READ = "https://vouchers.example/read";
const R_WRITE = "https://vouchers.example/write";
const R_IRREVERSIBLE = "https://vouchers.example/irreversible";
const R_FOREIGN = "https://vouchers.example/foreign";
const R_NONE = "https://vouchers.example/unclassified";

/** The shipped floors and classification, with the voucher type's declared classes at four resources. */
const POLICY: ApprovalFloorPolicy = {
  ...APPROVAL_FLOOR,
  classification: [
    ...APPROVAL_FLOOR.classification,
    { type: VOUCHER, resource: R_READ, cross_domain: false, actions: {}, entry_class: "consequential_read" },
    { type: VOUCHER, resource: R_WRITE, cross_domain: false, actions: {}, entry_class: "consequential_write" },
    { type: VOUCHER, resource: R_IRREVERSIBLE, cross_domain: false, actions: {}, entry_class: "irreversible_action" },
    { type: VOUCHER, resource: R_FOREIGN, cross_domain: true, actions: {}, entry_class: "consequential_read" },
  ] as never,
};

const at = (resource: string, type = VOUCHER, actions?: unknown) =>
  ({ type, resource, ...(actions === undefined ? {} : { actions }) }) as unknown as AuthorityEntry;
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const now = Math.floor(Date.now() / 1000);
const browser = { acr: "mfa", auth_time: now - 10 };

/** What `fn` did: returned a value, or threw (its name and message). */
function outcomeOf(fn: () => unknown): { returned: unknown } | { threw: string } {
  try {
    return { returned: fn() };
  } catch (e) {
    return { threw: `${(e as Error).name}: ${(e as Error).message}` };
  }
}

afterAll(async () => {
  for (const s of [...payServers, ...servers]) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});
const servers: Server[] = [];

describe("the declared class of another type's entry naming no action, in AS-owned configuration (@spec mission-template#prohibited-classes, progressive#fresh-approval, D1497)", () => {
  const file = (classification: unknown[]) =>
    JSON.stringify({ ...JSON.parse(JSON.stringify(APPROVAL_FLOOR)), classification: [...APPROVAL_FLOOR.classification, ...classification] });
  const loaded = (classification: unknown[]) => {
    const out = outcomeOf(() => loadApprovalFloor(file(classification)));
    return "returned" in out ? { loaded: (out.returned as ApprovalFloorPolicy).classification.at(-1) } : { refused: out.threw.replace(/^.*?: /, "") };
  };

  it("loads an entry_class for another type, with no actions or empty actions", () => {
    expect({
      absent: loaded([{ type: VOUCHER, resource: R_READ, cross_domain: false, entry_class: "consequential_read" }]),
      empty: loaded([{ type: VOUCHER, resource: R_WRITE, cross_domain: false, actions: {}, entry_class: "consequential_write" }]),
    }).toEqual({
      absent: { loaded: { type: VOUCHER, resource: R_READ, cross_domain: false, actions: {}, entry_class: "consequential_read" } },
      empty: { loaded: { type: VOUCHER, resource: R_WRITE, cross_domain: false, actions: {}, entry_class: "consequential_write" } },
    });
  });

  it("refuses at load an entry_class for mission_resource_access, an unknown class, and a classification with neither actions nor an entry_class", () => {
    const refused = (classification: unknown) => "refused" in loaded([classification]);
    expect({
      operationBased: refused({ type: "mission_resource_access", resource: R_READ, actions: { "a:b": "consequential_read" }, entry_class: "consequential_read" }),
      unknownClass: refused({ type: VOUCHER, resource: R_READ, entry_class: "harmless" }),
      neither: refused({ type: VOUCHER, resource: R_READ, actions: {} }),
    }).toEqual({ operationBased: true, unknownClass: true, neither: true });
  });
});

describe("the approval-authentication floor reads a declared entry's class (@spec mission#approval-authentication, D1497)", () => {
  const floor = (entry: AuthorityEntry, achieved: object = {}, interactive = false) =>
    evaluateApprovalFloor(POLICY, [entry], achieved, { interactive, nowSeconds: now });

  it("invokes the floors of the declared class: none for a read or a write, the high-risk floor for an irreversible action, whether actions are absent or empty", () => {
    for (const actions of [undefined, []]) {
      expect(floor(at(R_READ, VOUCHER, actions))).toEqual({ outcome: "not_applicable" });
      expect(floor(at(R_WRITE, VOUCHER, actions))).toEqual({ outcome: "not_applicable" });
      const headless = floor(at(R_IRREVERSIBLE, VOUCHER, actions));
      expect(headless.outcome).toBe("refused");
      expect((headless as { unclassified?: true }).unclassified).toBeUndefined();
      expect(floor(at(R_IRREVERSIBLE, VOUCHER, actions), browser, true)).toEqual({ outcome: "satisfied", floors: ["high-risk-authority"] });
    }
  });

  it("refuses as unclassified the same type with no declaration, an undeclared type, an operation-based entry naming no action, and an entry whose actions hold a non-string element", () => {
    for (const entry of [at(R_NONE), at(R_READ, UNDECLARED), at(R_READ, "mission_resource_access", []), at(R_READ, VOUCHER, [42]), at(R_READ, VOUCHER, ["redeem"])]) {
      expect(floor(entry, browser, true), JSON.stringify(entry)).toMatchObject({ outcome: "refused", unclassified: true });
    }
  });
});

describe("D37's write-bearing test reads a declared entry's class (@spec mission#approval-authentication, D37, D1497)", () => {
  it("is a write for every declared class but a read, and for an unclassifiable entry; an action-naming entry is classified by its actions, so one naming an action the classification does not name is a write (D1498)", () => {
    expect({
      read: isWriteBearing([at(R_READ)], POLICY),
      readEmpty: isWriteBearing([at(R_READ, VOUCHER, [])], POLICY),
      write: isWriteBearing([at(R_WRITE)], POLICY),
      irreversible: isWriteBearing([at(R_IRREVERSIBLE)], POLICY),
      undeclared: isWriteBearing([at(R_READ, UNDECLARED)], POLICY),
      readWithNoClassification: isWriteBearing([at(R_READ)], undefined),
      actionRead: isWriteBearing([at(R_READ, VOUCHER, ["redeem"])], POLICY),
    }).toEqual({ read: false, readEmpty: false, write: true, irreversible: true, undeclared: true, readWithNoClassification: true, actionRead: true });
  });
});

describe("an unvalidated floor declaring a class for mission_resource_access classifies none of its entries naming no action (@spec mission#other-types, mission#approval-authentication, D37, D1497)", () => {
  const R_OPERATION = "https://operations.example/declared-for-the-operation-type";
  /**
   * A floor built in code, as buildAuthorizationServer accepts one without
   * loadApprovalFloor's validation (which refuses this declaration): a read
   * class declared at R_OPERATION for the operation-based type and, as the
   * control, for the voucher type. No shipped classification reaches it.
   */
  const PROGRAMMATIC = {
    ...APPROVAL_FLOOR,
    classification: [
      ...APPROVAL_FLOOR.classification,
      { type: "mission_resource_access", resource: R_OPERATION, cross_domain: false, actions: {}, entry_class: "consequential_read" },
      { type: VOUCHER, resource: R_OPERATION, cross_domain: false, actions: {}, entry_class: "consequential_read" },
    ],
  } as unknown as ApprovalFloorPolicy;
  const read = (entry: AuthorityEntry) => ({ by: classifyEntry(PROGRAMMATIC, entry).by, writeBearing: isWriteBearing([entry], PROGRAMMATIC) });

  it("leaves an operation-based entry naming no action, its actions empty or absent, unclassified and write-bearing; the same declaration classifies the voucher type's entry a read", () => {
    expect({
      empty: read(at(R_OPERATION, "mission_resource_access", [])),
      absent: read(at(R_OPERATION, "mission_resource_access")),
      voucher: read(at(R_OPERATION)),
    }).toEqual({
      empty: { by: "none", writeBearing: true },
      absent: { by: "none", writeBearing: true },
      voucher: { by: "declared", writeBearing: false },
    });
  });
});

describe("a declared entry at the Mission approval (@spec mission#approval-authentication, mission#other-types, D37, D1497)", () => {
  /** Bob approving for himself. */
  const SELF = { sub: "bob", subject: null } as const;
  const READ: Json = { type: VOUCHER, locations: [RS_B] };
  const WRITE: Json = { type: VOUCHER, locations: [RS_A], actions: [] };
  const NOT_DECLARED: Json = { type: UNDECLARED, locations: [RS_B] };
  let h: PayHarness;
  const voucher = { metadata: { description: "a voucher (D1497 test type)" }, validate: () => undefined };

  beforeAll(async () => {
    h = await payAssembly({
      types: { [PAY]: paymentType(), [VOUCHER]: voucher, [UNDECLARED]: voucher } as never,
      ceiling: [READ, WRITE, NOT_DECLARED],
      classification: [
        { type: VOUCHER, resource: RS_B, cross_domain: false, actions: {}, entry_class: "consequential_read" },
        { type: VOUCHER, resource: RS_A, cross_domain: false, actions: {}, entry_class: "consequential_write" },
      ],
    });
  });

  it("approves a declared read the Subject approves for itself, and a declared write a distinct Approver approves, each creating the Mission and issuing a code", async () => {
    const self = await decide(h, [READ], RS_B, undefined, { approver: SELF });
    const distinct = await decide(h, [WRITE], RS_A);
    expect({
      self: [self.status, self.created, new URL(self.location || "http://x").searchParams.get("code") !== null],
      distinct: [distinct.status, distinct.created, new URL(distinct.location || "http://x").searchParams.get("code") !== null],
    }).toEqual({ self: [303, 1, true], distinct: [303, 1, true] });
  });

  it("refuses a declared write the Subject approves for itself (D37), and an undeclared entry for any Approver, creating no Mission", async () => {
    const selfWrite = await decide(h, [WRITE], RS_A, undefined, { render: false, approver: SELF });
    const undeclared = await decide(h, [NOT_DECLARED], RS_B);
    expect({
      selfWrite: [new URL(selfWrite.location || "http://x").searchParams.get("error_description"), selfWrite.created],
      undeclared: [undeclared.status, undeclared.created],
    }).toEqual({ selfWrite: ["write-bearing missions require a distinct approver", 0], undeclared: [400, 0] });
  });
});

describe("a template dispatch reads a declared entry's class (@spec mission-template#prohibited-classes, mission-template#dispatch, D1497)", () => {
  const ISS = "https://as.declared.test";
  let statusKey: CryptoKey;
  let seq = 0;
  beforeAll(async () => {
    ({ privateKey: statusKey } = (await generateKeyPair("ES256", { extractable: true })) as { privateKey: CryptoKey });
  });

  /** A template Bob consents for Alice holding `held` alone, dispatched for Alice: what the dispatch did. */
  function dispatched(held: AuthorityEntry, options: { mapping?: boolean } = {}): unknown {
    const kernel = new MissionKernel({
      issuer: ISS,
      policy: { policy_version: "declared-1", ceiling: [held] } as never,
      authoritySourceCatalog: testAuthoritySourceCatalog([held], ["agent"], ["bob"]),
      statusKey,
      statusKid: "declared-status",
      deploymentTypes: TYPES,
    });
    const store = new TemplateStore();
    const template = createTemplate(
      store,
      {
        template_version: "1",
        issuer: ISS,
        approver: { iss: ISS, sub: "bob" },
        ceiling: [held],
        dispatch_policy: { id: "read-only-reconciliation", version: "1" },
        dispatchers: ["dispatcher"],
        recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["agent"] },
        per_instance_lifetime_s: 900,
        max_active: 3,
        rate_per_min: 30,
        review_cadence_s: 86400,
        approval_event_id: `apev-declared-${++seq}`,
        expires_at: EXPIRES_AT,
      },
      { ...kernel.authoritySourceOptions(), dispatchPolicies: DEMO_DISPATCH_POLICIES, deploymentTypes: TYPES, approverRoleSubs: new Set(["bob"]), approverApprovesFor: new Map([["bob", new Set(["alice"])]]), approvalFloor: POLICY } as never,
    );
    try {
      const { mission } = dispatchFromTemplate(kernel, store, {
        templateId: template.id,
        dispatchEventId: `declared-dispatch-${seq}`,
        dispatcher: "dispatcher",
        intent: validateMissionIntent(JSON.stringify({ goal: "Redeem Acme vouchers", target_resources: [held.resource], expires_at: EXPIRES_AT })),
        subject: { iss: ISS, sub: "alice" },
        policyVersion: DERIVATION_POLICY.policy_version,
        dispatchPolicies: DEMO_DISPATCH_POLICIES,
        // A non-empty name list: the action-name check must not throw on an entry naming no action.
        dispatchProhibitedActions: DISPATCH_PROHIBITED_ACTIONS,
        ...(options.mapping === false ? {} : { prohibitedMapping: publishedProhibitedPredicateMapping(POLICY, []) }),
        approverRoleSubs: new Set(["bob"]),
        approverApprovesFor: new Map([["bob", new Set(["alice"])]]),
      } as never);
      return { committed: mission.authority_set };
    } catch (e) {
      return e instanceof DispatchError ? { refused: e.reason } : { threw: `${(e as Error).name}: ${(e as Error).message}` };
    }
  }

  it("commits a declared read and a declared write, whether actions are absent or empty, under a non-empty dispatch-prohibited name list", () => {
    expect(DISPATCH_PROHIBITED_ACTIONS.length).toBeGreaterThan(0);
    expect({
      read: dispatched(at(R_READ)),
      readEmpty: dispatched(at(R_READ, VOUCHER, [])),
      write: dispatched(at(R_WRITE)),
    }).toEqual({
      read: { committed: [at(R_READ)] },
      readEmpty: { committed: [at(R_READ, VOUCHER, [])] },
      write: { committed: [at(R_WRITE)] },
    });
  });

  it("refuses dispatch_prohibited_class a declared irreversible action and declared cross-domain authority, by class, though no action name is on the prohibited list", () => {
    expect({ irreversible: dispatched(at(R_IRREVERSIBLE)), foreign: dispatched(at(R_FOREIGN)) }).toEqual({
      irreversible: { refused: "dispatch_prohibited_class" },
      foreign: { refused: "dispatch_prohibited_class" },
    });
  });

  it("refuses dispatch_prohibited_class the type with no declaration there, an undeclared type, and a declared read where the dispatch is given no classification", () => {
    expect({
      none: dispatched(at(R_NONE)),
      undeclared: dispatched(at(R_READ, UNDECLARED)),
      noMapping: dispatched(at(R_READ), { mapping: false }),
    }).toEqual({
      none: { refused: "dispatch_prohibited_class" },
      undeclared: { refused: "dispatch_prohibited_class" },
      noMapping: { refused: "dispatch_prohibited_class" },
    });
  });
});

describe("a declared read dispatched through the token endpoint (@spec mission-template#grant-type, D1497)", () => {
  const CLIENT = "declared-dispatch-agent";
  // At the payments resource, an audience the scope-projection mapping names, so a token can carry it.
  const READ = { type: VOUCHER, resource: CANONICAL_RESOURCE };
  const HTTP_POLICY: ApprovalFloorPolicy = {
    ...POLICY,
    classification: [...POLICY.classification, { type: VOUCHER, resource: CANONICAL_RESOURCE, cross_domain: false, actions: {}, entry_class: "consequential_read" }] as never,
  };
  let as: BuiltAs;
  let issuer: string;
  let clientKey: CryptoKey;
  let dpop: CryptoKeyPair;

  beforeAll(async () => {
    const server = createServer();
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    servers.push(server);
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const keys = await generateKeyPair("ES256", { extractable: true });
    clientKey = keys.privateKey;
    dpop = await generateKeyPair("ES256", { extractable: true });
    const ceiling = [...DERIVATION_POLICY.ceiling, READ];
    as = await buildAuthorizationServer({
      issuer,
      allowHeadlessAdjudication: true,
      serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
      approvalFloor: HTTP_POLICY,
      additionalAuthorizationDetailsTypes: TYPES,
      derivationPolicy: { ...DERIVATION_POLICY, ceiling },
      authoritySources: {
        ...AUTHORITY_SOURCES,
        entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT], ceiling } : e)),
      },
      testClients: [
        {
          client_id: CLIENT,
          grant_types: ["authorization_code", MISSION_DISPATCH_GRANT_TYPE],
          response_types: ["code"],
          redirect_uris: ["http://localhost:9999/cb"],
          token_endpoint_auth_method: "private_key_jwt",
          token_endpoint_auth_signing_alg: "ES256",
          jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
          authorization_details_types: ["mission_resource_access", VOUCHER],
        },
      ],
    } as never);
    server.on("request", as.provider.callback());
  });

  async function token(params: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
    const send = async (nonce?: string) =>
      fetch(`${issuer}/token`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await new SignJWT({ htm: "POST", htu: `${issuer}/token`, ...(nonce ? { nonce } : {}) })
            .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
            .setIssuedAt()
            .setJti(crypto.randomUUID())
            .sign(dpop.privateKey),
        },
        body: new URLSearchParams({
          ...params,
          client_assertion: await new SignJWT({})
            .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
            .setIssuer(CLIENT)
            .setSubject(CLIENT)
            .setAudience(issuer)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(clientKey),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
    let res = await send();
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send(nonce);
    const text = await res.text();
    try {
      return { status: res.status, body: JSON.parse(text) as Record<string, unknown> };
    } catch {
      return { status: res.status, body: { error: text.slice(0, 60) } };
    }
  }

  it("commits the instance and mints a token carrying the entry as the ceiling holds it", async () => {
    const res = await fetch(`${issuer}/templates`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify({
        template_version: "1",
        issuer,
        approver: { iss: issuer, sub: "bob" },
        ceiling: [READ],
        dispatch_policy: { id: "read-only-reconciliation", version: "1" },
        dispatchers: [CLIENT],
        recipients: { subjects: [{ iss: issuer, sub: "bob" }], agents: ["subagent-invoice-extractor"] },
        per_instance_lifetime_s: 900,
        max_active: 3,
        rate_per_min: 30,
        review_cadence_s: 86400,
        approval_event_id: "declared-dispatch-template",
        expires_at: EXPIRES_AT,
      }),
    });
    const created = (await res.json()) as { template_id?: string };
    expect(res.status, JSON.stringify(created)).toBe(201);
    const d = await token({
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: created.template_id as string,
      mission_intent: JSON.stringify({ intent: { goal: "Redeem Acme vouchers", target_resources: [CANONICAL_RESOURCE], expires_at: EXPIRES_AT } }),
      dispatch_event_id: "declared-dispatch-evt-1",
    });
    expect([d.status, d.status === 200 ? decodeJwt(d.body.access_token as string).authorization_details : d.body]).toEqual([200, [READ]]);
  });
});

describe("a Progressive drawdown of an entry naming no action falls back to a fresh approval (@spec progressive#fresh-approval, progressive#ceiling-test, D1497)", () => {
  it("never adjudicates by policy a requested entry naming no action that the predecessor does not hold, even were a ceiling to hold it: it is unclassified there", () => {
    const read = { type: "mission_resource_access", resource: "https://payments.example/mcp", actions: ["payments:invoice.read"] } as AuthorityEntry;
    const list = { ...read, actions: ["payments:invoice.list"] } as AuthorityEntry;
    const declared = at(R_READ);
    const inputs: DrawdownAdjudicationInputs = {
      predecessor_id: "msn_declared",
      ceiling: [read, list, declared],
      effective: [read],
      requested: [read, declared],
      drawdown_policy: { id: "drawdown-std", version: "1", digest: "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" },
      policy_verified: true,
      rules: { max_added_actions: 5, ceiling_review_cadence_s: 86400 },
      ceiling_consented_at: "2026-11-02T11:00:00Z", // date-literal: controlled-clock
      now: "2026-11-02T12:00:00Z", // date-literal: controlled-clock
      action_classes: { "payments:invoice.read": "consequential_read", "payments:invoice.list": "consequential_read" },
      external_communication_actions: [],
      cross_domain: { [R_READ]: false, "https://payments.example/mcp": false },
      live_children: [],
      restrictions: [],
      chain_drawdowns: [],
      chain_rate_bound: { maxDrawdowns: 5, windowSeconds: 3600 },
    };
    expect(outcomeOf(() => decideDrawdown(inputs))).toEqual({ returned: { outcome: "fresh_approval", reason: "unclassified_action" } });
  });
});

describe("a recorded template dispatch's governance gate classifies actions alone (@spec approval-governance#assertion-authority, D1497)", () => {
  it("refuses governance_unclassified_action an Authority Set holding an entry naming no action, its actions empty or absent", () => {
    const ref = { id: "standing-payment", version: "1", digest: "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" };
    const rule = {
      recency: { ceilings: { default: 3600 }, clock_skew_s: 60, exceptions: {} },
      deciding_policy: ref,
      classification: { "payments:invoice.read": ["consequential_read"] },
    };
    const read = { type: "mission_resource_access", resource: "https://payments.example/mcp", actions: ["payments:invoice.read"] } as AuthorityEntry;
    const gate = (extra: AuthorityEntry[]) => {
      const out = templateGovernanceGate(rule as never, {
        deciding: ref as never,
        approved_at: "2026-11-02T11:00:00Z", // date-literal: controlled-clock
        authority: [read, ...extra],
        consumptionBound: false,
        decided_at: "2026-11-02T11:30:00Z", // date-literal: controlled-clock
      });
      return out.ok ? out : { ok: false, reason: out.reason };
    };
    expect({ control: gate([]), empty: gate([at(R_READ, VOUCHER, [])]), absent: gate([at(R_READ)]) }).toEqual({
      control: { ok: true },
      empty: { ok: false, reason: "governance_unclassified_action" },
      absent: { ok: false, reason: "governance_unclassified_action" },
    });
  });
});
