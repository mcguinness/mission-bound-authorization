/**
 * @spec mission#approval-authentication, mission-template#template-consent,
 * mission-template#dispatch (Governance D37, D1497 qualification 1): one
 * write-separation rule at template consent and at every Dispatch.
 * Write-bearing authority needs an Approver distinct from every Subject it is
 * approved for, who holds the approver role; read-only authority may be
 * self-approved.
 *
 * - Consent (the kernel, the admin stand-in, the human consent route): a
 *   write-bearing Template Ceiling is refused when the consenting Approver is
 *   any listed recipient Subject or lacks the approver role. Nothing is
 *   created and a proposal stays pending.
 * - Dispatch: the instance's final Authority Set is checked against the
 *   selected Subject and the template's Approver of record, on the path that
 *   commits a new instance, so a template consented before the rule (its
 *   stored shape seeded here) dispatches no self-approved write-bearing
 *   instance, is not rewritten, and a retried Dispatch still recovers the
 *   instance it committed. A read-only instance for the same Subject still
 *   dispatches.
 * - The token endpoint establishes a template's sole listed Subject as the
 *   instance's Subject, so a template a distinct Approver consented for
 *   another Subject dispatches.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { computeAnchor, MISSION_TEMPLATE_TYP, type JsonValue } from "@mission/core";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, DERIVATION_POLICY, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import {
  ApprovalSessionStore,
  type AuthorityEntry,
  buildAuthorizationServer,
  type BuiltAs,
  createTemplate,
  type CreateTemplateInput,
  type DispatchInput,
  type DispatchPolicies,
  dispatchFromTemplate,
  IntentError,
  MissionKernel,
  type MissionTemplate,
  TemplateStore,
} from "../src/index.js";
import { browserApprovalHeaders, renderedTemplateRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

const ISS = "https://as.write-separation.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const READ: AuthorityEntry = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } };
const WRITE: AuthorityEntry = {
  type: "mission_resource_access",
  resource: RESOURCE,
  actions: ["payments:payment.schedule"],
  constraints: { max_amount: { amount: "200.00", currency: "USD" }, vendors: ["acme"] },
};
/** Bob and Dana hold the approver role; Carol may activate the source but does not. */
const ROLE = new Set(["bob", "dana"]);
/** Each consenting Approver here approves for the Subjects it consents for, so only write separation refuses (D1497 F1). */
const APPROVES_FOR: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["bob", new Set(["alice", "carol"])],
  ["carol", new Set(["alice"])],
  ["dana", new Set(["alice", "bob", "carol"])],
]);
const REGISTRY: DispatchPolicies = { "test-policy": { version: "1", content_type: "application/json", content: JSON.stringify({ id: "test-policy" }) } };

let statusKey: CryptoKey;
let kernel: MissionKernel;
let store: TemplateStore;
let seq = 0;

beforeAll(async () => {
  ({ privateKey: statusKey } = (await generateKeyPair("ES256", { extractable: true })) as { privateKey: CryptoKey });
});
beforeEach(() => {
  kernel = new MissionKernel({
    issuer: ISS,
    policy: DERIVATION_POLICY as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["worker"], ["bob", "carol", "dana"]),
    statusKey,
    statusKid: "ws-status",
  });
  store = new TemplateStore();
});
const servers: Server[] = [];
afterAll(async () => {
  for (const s of servers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

const subjects = (...subs: string[]) => subs.map((sub) => ({ iss: ISS, sub }));

/** The template body `approver` consents for `recipients`. */
const body = (approver: string, recipients: string[], ceiling: AuthorityEntry[]): CreateTemplateInput => ({
  template_version: "ws-1",
  issuer: ISS,
  approver: { iss: ISS, sub: approver },
  ceiling,
  dispatch_policy: { id: "test-policy", version: "1" },
  dispatchers: ["orchestrator"],
  recipients: { subjects: subjects(...recipients), agents: ["worker"] },
  per_instance_lifetime_s: 900,
  max_active: 10,
  rate_per_min: 30,
  review_cadence_s: 86400,
  approval_event_id: `ws-consent-${++seq}`,
  expires_at: EXPIRES_AT,
});

/** The error's class, as its constructor names it. */
const nameOf = (e: unknown) => (e instanceof IntentError ? "IntentError" : (e as Error).name);

/** What a consent did: the template it created, or the refusal (error name, code and message). */
function consent(input: CreateTemplateInput, roles: ReadonlySet<string> | null = ROLE): { created: MissionTemplate } | { refused: string } {
  try {
    return {
      created: createTemplate(store, input, {
        ...kernel.authoritySourceOptions(),
        dispatchPolicies: REGISTRY,
        approvalFloor: APPROVAL_FLOOR,
        approverApprovesFor: APPROVES_FOR,
        ...(roles ? { approverRoleSubs: roles } : {}),
      } as never),
    };
  } catch (e) {
    return { refused: `${nameOf(e)} ${(e as { code?: string }).code ?? ""}: ${(e as Error).message}` };
  }
}

/**
 * A template as a consent before D37 at consent stored it: consented by
 * `consenter` (who may consent it today), then its Approver of record set to
 * `approver` with the commitment recomputed, as the earlier consent committed
 * it. Nothing else differs.
 */
function preFix(approver: string, recipients: string[], ceiling: AuthorityEntry[]): MissionTemplate {
  const consenter = recipients.includes("dana") ? "bob" : "dana";
  const made = consent(body(consenter, recipients, ceiling));
  if (!("created" in made)) throw new Error(`seed consent refused: ${made.refused}`);
  const t = made.created;
  const stored = { ...t, approver: { iss: ISS, sub: approver } };
  const hash = computeAnchor(MISSION_TEMPLATE_TYP, ISS, {
    template_version: stored.template_version,
    ceiling: stored.ceiling,
    dispatch_policy: stored.dispatch_policy,
    dispatchers: stored.dispatchers,
    recipients: stored.recipients,
    per_instance_lifetime_s: stored.per_instance_lifetime_s,
    max_active: stored.max_active,
    rate_per_min: stored.rate_per_min,
    review_cadence_s: stored.review_cadence_s,
    approver: stored.approver,
    expires_at: stored.expires_at,
  } as unknown as JsonValue);
  store.db.prepare("UPDATE templates SET approver_sub = ?, template_hash = ? WHERE id = ?").run(approver, hash, t.id);
  return store.get(t.id) as MissionTemplate;
}

/** What a Dispatch for `subject` did: the committed instance's id and authority, or the refusal. */
function dispatch(
  template: MissionTemplate,
  subject: string,
  over: Partial<DispatchInput> = {},
): { committed: { id: string; subject: string; authority: AuthorityEntry[] } } | { refused: string } {
  try {
    const { mission } = dispatchFromTemplate(kernel, store, {
      templateId: template.id,
      dispatchEventId: `ws-dispatch-${++seq}`,
      dispatcher: "orchestrator",
      intent: kernel.validateIntent(JSON.stringify({ goal: "Reconcile Acme", target_resources: [RESOURCE], expires_at: EXPIRES_AT })),
      subject: { iss: ISS, sub: subject },
      policyVersion: DERIVATION_POLICY.policy_version,
      dispatchPolicies: REGISTRY,
      approverRoleSubs: ROLE,
      approvalFloor: APPROVAL_FLOOR,
      approverApprovesFor: APPROVES_FOR,
      ...over,
    } as never);
    return { committed: { id: mission.id, subject: mission.subject.sub, authority: mission.authority_set } };
  } catch (e) {
    const reason = (e as { reason?: string }).reason;
    return { refused: `${nameOf(e)} ${(e as { code?: string }).code ?? reason ?? ""}: ${(e as Error).message}` };
  }
}
/** The refusal D37 answers, its cause named, so a refusal by another check never satisfies a D37 case. */
const D37 = "IntentError access_denied: write-bearing missions require a distinct approver";
const writes = (r: ReturnType<typeof dispatch>) => ("committed" in r ? r.committed.authority.some((e) => e.actions.includes("payments:payment.schedule")) : undefined);

describe("D37 at template consent (@spec mission#approval-authentication, mission-template#template-consent, D1497)", () => {
  it("refuses a write-bearing ceiling the Approver consents for itself, without the approver role, or with no role set given, creating nothing; creates a read-only ceiling it consents for itself and a write-bearing one a distinct role-holder consents", () => {
    const selfWrite = body("bob", ["bob"], [READ, WRITE]);
    const noRole = body("carol", ["alice"], [READ, WRITE]);
    const noRoleSet = body("bob", ["alice"], [READ, WRITE]);
    const outcomes = {
      selfWrite: consent(selfWrite),
      noRole: consent(noRole),
      noRoleSet: consent(noRoleSet, null),
      selfRead: "created" in consent(body("bob", ["bob"], [READ])),
      distinct: "created" in consent(body("bob", ["alice"], [READ, WRITE])),
    };
    expect(outcomes).toEqual({
      selfWrite: { refused: D37 },
      noRole: { refused: D37 },
      noRoleSet: { refused: D37 },
      selfRead: true,
      distinct: true,
    });
    expect([selfWrite, noRole, noRoleSet].map((b) => store.getByApprovalEvent(b.approval_event_id))).toEqual([undefined, undefined, undefined]);
  });

  it("refuses a write-bearing ceiling whose consenting Approver is any one of several recipient Subjects; one it is none of is created, and each recipient dispatches a write-bearing instance", () => {
    const among = body("bob", ["alice", "bob"], [READ, WRITE]);
    expect(consent(among)).toEqual({ refused: D37 });
    expect(store.getByApprovalEvent(among.approval_event_id)).toBeUndefined();
    const made = consent(body("bob", ["alice", "carol"], [READ, WRITE]));
    if (!("created" in made)) throw new Error(made.refused);
    const alice = dispatch(made.created, "alice");
    const carol = dispatch(made.created, "carol");
    expect({ alice: writes(alice), carol: writes(carol) }).toEqual({ alice: true, carol: true });
  });
});

describe("D37 at Dispatch, for a template consented before D37 at consent (@spec mission#approval-authentication, mission-template#dispatch, D1497)", () => {
  it("refuses a write-bearing instance for the Subject who is the Approver of record, creates nothing, and leaves the stored template unchanged; a read-only instance for that Subject still dispatches", () => {
    const t = preFix("bob", ["bob"], [READ, WRITE]);
    const before = store.get(t.id);
    const refused = dispatch(t, "bob");
    expect({ refused, missions: kernel.allMissions().length, stored: store.get(t.id) }).toEqual({ refused: { refused: D37 }, missions: 0, stored: before });
    const readOnly = dispatch(t, "bob", { proposedAuthority: [READ] });
    expect({ committed: "committed" in readOnly, writes: writes(readOnly) }).toEqual({ committed: true, writes: false });
  });

  it("refuses a write-bearing instance where the Approver of record no longer holds the approver role, though it is distinct from the Subject", () => {
    const made = consent(body("bob", ["alice"], [READ, WRITE]));
    if (!("created" in made)) throw new Error(made.refused);
    expect({ held: writes(dispatch(made.created, "alice")), revoked: dispatch(made.created, "alice", { approverRoleSubs: new Set(["dana"]) }) }).toEqual({
      held: true,
      revoked: { refused: D37 },
    });
  });

  it("refuses the write-bearing instance of the recipient who is the Approver of record among several, and dispatches the others", () => {
    const t = preFix("bob", ["alice", "bob"], [READ, WRITE]);
    const bob = dispatch(t, "bob");
    const alice = dispatch(t, "alice");
    expect({ bob, alice: writes(alice) }).toEqual({ bob: { refused: D37 }, alice: true });
  });

  it("refuses the self-approved write-bearing instance of a template whose ceiling also holds an operation-based entry naming no action, leaving the template unchanged; no instance holds that entry", () => {
    const t = preFix("bob", ["bob"], [READ, WRITE]);
    store.db.prepare("UPDATE templates SET ceiling_json = ? WHERE id = ?").run(JSON.stringify([READ, WRITE, { ...WRITE, actions: [] }]), t.id);
    const seeded = store.get(t.id) as MissionTemplate;
    const refused = dispatch(seeded, "bob");
    const readOnly = dispatch(seeded, "bob", { proposedAuthority: [READ] });
    expect({ refused, readOnly: "committed" in readOnly ? readOnly.committed.authority.map((e) => e.actions) : readOnly, stored: store.get(t.id) }).toEqual({
      refused: { refused: D37 },
      readOnly: [["payments:invoice.read"]],
      stored: seeded,
    });
  });
});

describe("D37 at Dispatch runs on the path that commits a new instance (@spec mission-template#dispatch, D1497)", () => {
  it("refuses a retried dispatch_event_id after a refusal again, and recovers the committed instance for one retried after a success, though the role has been revoked since", () => {
    const t = preFix("bob", ["bob"], [READ, WRITE]);
    const refusedKey = { dispatchEventId: "ws-retry-refused" };
    expect([dispatch(t, "bob", refusedKey), dispatch(t, "bob", refusedKey), kernel.allMissions().length]).toEqual([{ refused: D37 }, { refused: D37 }, 0]);
    const made = consent(body("bob", ["alice"], [READ, WRITE]));
    if (!("created" in made)) throw new Error(made.refused);
    const key = { dispatchEventId: "ws-retry-committed" };
    const first = dispatch(made.created, "alice", key);
    if (!("committed" in first)) throw new Error(first.refused);
    const revoked = { approverRoleSubs: new Set<string>() };
    expect({ retried: dispatch(made.created, "alice", { ...key, ...revoked }), fresh: dispatch(made.created, "alice", revoked) }).toEqual({
      retried: { committed: first.committed },
      fresh: { refused: D37 },
    });
  });
});

describe("D37 at the template consent routes, and the token endpoint's Subject (@spec mission-template#template-consent, mission-template#grant-type, D1497)", () => {
  const CLIENT = "ws-dispatch-agent";
  const SESSIONS = new ApprovalSessionStore();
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
    as = await buildAuthorizationServer({
      issuer,
      approvalSessions: SESSIONS,
      allowHeadlessAdjudication: true,
      serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
      dispatchPolicies: REGISTRY,
      authoritySources: {
        ...AUTHORITY_SOURCES,
        entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT] } : e)),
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
        },
      ],
    } as never);
    server.on("request", as.provider.callback());
  });

  const templateBody = (approver: string | undefined, recipients: string[], event?: string) => {
    const { approval_event_id: _e, approver: _a, issuer: _i, ...rest } = body("bob", recipients, [READ, WRITE]);
    return {
      ...rest,
      dispatchers: [CLIENT],
      recipients: { subjects: recipients.map((sub) => ({ iss: issuer, sub })), agents: ["subagent-invoice-extractor"] },
      ...(approver ? { issuer, approver: { iss: issuer, sub: approver }, approval_event_id: event } : {}),
    };
  };
  const post = (path: string, payload: unknown, headers: Record<string, string> = { "x-service-token": DEV_SERVICE_TOKEN }) =>
    fetch(`${issuer}${path}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(payload) });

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

  it("refuses at the administrative stand-in a write-bearing template Bob asserts consent to for himself, creating nothing", async () => {
    const res = await post("/templates", templateBody("bob", ["bob"], "ws-admin-self"));
    const answer = (await res.json()) as { error?: string; error_description?: string };
    expect({ status: res.status, error: answer.error, description: answer.error_description, created: as.templateStore.getByApprovalEvent("ws-admin-self") }).toEqual({
      status: 400,
      error: "access_denied",
      // The description names D37, so a refusal by another check fails here.
      description: "write-bearing missions require a distinct approver",
      created: undefined,
    });
  });

  it("refuses at the human consent a write-bearing template the Approver consents to for itself, 403 access_denied, the proposal still pending and no template created", async () => {
    const proposed = await post("/templates/proposals", templateBody(undefined, ["bob"]));
    const { proposal_id: id } = (await proposed.json()) as { proposal_id: string };
    expect(proposed.status).toBe(201);
    const headers = browserApprovalHeaders(SESSIONS, id, { sub: "bob" }, "");
    // The consent page renders Bob nothing here and keeps no revision (D1497 round 2), so the decision names none it holds.
    const decided = await post(`/templates/proposals/${id}/decide`, { decision: "approve", render_revision: "none-rendered" }, headers);
    // The status first: a refusal answered in another shape fails here, on the assertion.
    expect(decided.status).toBe(403);
    expect({ body: await decided.json(), created: as.templateStore.getByApprovalEvent(`apev_${id}`) }).toEqual({
      body: { error: "access_denied", error_description: "write-bearing missions require a distinct approver" },
      created: undefined,
    });
    // Still pending: only a pending proposal takes a decision.
    const denied = await post(`/templates/proposals/${id}/decide`, { decision: "deny" }, headers);
    expect([denied.status, await denied.json()]).toEqual([200, { proposal_id: id, state: "denied" }]);
  });

  it("refuses at the human consent a report.write template Alice consents to for herself, 403 with the D37 description, no template created: the floor classifies report.write consequential_write, though no write list names it (D1498)", async () => {
    const reportWrite = { type: "mission_resource_access", resource: "http://localhost:4410/api", actions: ["reports:report.write"] };
    const proposed = await post("/templates/proposals", { ...templateBody(undefined, ["alice"]), ceiling: [reportWrite] });
    const { proposal_id: id } = (await proposed.json()) as { proposal_id: string };
    expect(proposed.status).toBe(201);
    const alice = browserApprovalHeaders(SESSIONS, id, { sub: "alice" }, "");
    const page = await fetch(`${issuer}/templates/proposals/${id}`, { headers: alice });
    // A page rendered to her holds a revision she could decide under; one refused holds none.
    const revision = page.status === 200 ? await renderedTemplateRevision(issuer, id, alice) : "none-rendered";
    const decided = await post(`/templates/proposals/${id}/decide`, { decision: "approve", render_revision: revision }, alice);
    expect({
      page: page.status,
      status: decided.status,
      body: await decided.json(),
      created: as.templateStore.getByApprovalEvent(`apev_${id}`),
    }).toEqual({
      page: 403,
      status: 403,
      body: { error: "access_denied", error_description: "write-bearing missions require a distinct approver" },
      created: undefined,
    });
  });

  it("control: at the human consent a distinct Approver holding the role, who approves for the listed Subject, consents the same write-bearing ceiling (Bob for Alice), creating the template", async () => {
    const proposed = await post("/templates/proposals", templateBody(undefined, ["alice"]));
    const { proposal_id: id } = (await proposed.json()) as { proposal_id: string };
    expect(proposed.status).toBe(201);
    const bob = browserApprovalHeaders(SESSIONS, id, { sub: "bob" }, "");
    const decided = await post(`/templates/proposals/${id}/decide`, { decision: "approve", render_revision: await renderedTemplateRevision(issuer, id, bob) }, bob);
    expect(decided.status, await decided.clone().text()).toBe(201);
    expect(as.templateStore.getByApprovalEvent(`apev_${id}`)?.approver.sub).toBe("bob");
  });

  it("dispatches through the token endpoint a write-bearing template a distinct Approver consented for its sole listed Subject, the instance acting for that Subject", async () => {
    const res = await post("/templates", templateBody("bob", ["alice"], "ws-sole-subject"));
    const created = (await res.json()) as { template_id?: string };
    expect(res.status, JSON.stringify(created)).toBe(201);
    const d = await token({
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: created.template_id as string,
      mission_intent: JSON.stringify({ intent: { goal: "Schedule Acme payments", target_resources: [RESOURCE], expires_at: EXPIRES_AT } }),
      dispatch_event_id: "ws-sole-subject-dispatch",
    });
    const claims = d.status === 200 ? decodeJwt(d.body.access_token as string) : d.body;
    const mission = d.status === 200 ? as.kernel.allMissions().find((m) => m.approval_basis?.type === "template") : undefined;
    expect({ status: d.status, subject: mission?.subject.sub, approver: mission?.approver?.sub, claims: d.status === 200 ? "token" : claims }).toEqual({
      status: 200,
      subject: "alice",
      approver: "bob",
      claims: "token",
    });
  });
});
