/**
 * @spec mission#approval-event (step 2), mission-template#template-consent,
 * mission-template#dispatch (D1497 fix round F1): an approval for another
 * principal needs the Approver's local approve-for authorization over that
 * Subject (the issuance profile's Subject Establishment), on the template
 * path too, for read and write authority alike.
 *
 * - Consent (the kernel, the administrative stand-in, the human consent
 *   route): every listed Subject of this issuer is the consenting Approver
 *   itself or one it approves for. Otherwise the consent is refused
 *   `access_denied`, nothing is created and a proposal stays pending.
 * - Dispatch: the selected Subject is checked against the template's
 *   Approver of record on the path that commits a new instance, so a
 *   template stored before the check (its shape seeded here) dispatches no
 *   instance for a Subject its Approver may not approve for, is not
 *   rewritten, and a retried Dispatch still recovers the instance it
 *   committed.
 *
 * Local policy here is identity.json's `approves_for`: Bob approves for
 * Alice, Dana for another Subject only, Alice for none.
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
import { AUTHORITY_SOURCES, DERIVATION_POLICY, DEV_SERVICE_TOKEN, USERS } from "@mission/demo-data";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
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

const ISS = "https://as.approve-for.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const READ: AuthorityEntry = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } };
const WRITE: AuthorityEntry = {
  type: "mission_resource_access",
  resource: RESOURCE,
  actions: ["payments:payment.schedule"],
  constraints: { max_amount: { amount: "200.00", currency: "USD" }, vendors: ["acme"] },
};
/** identity.json's approver role and approve-for sets: Bob approves for Alice, Dana for another Subject, Alice for none. */
const ROLE = new Set(USERS.filter((u) => u.roles.includes("approver")).map((u) => u.sub));
const APPROVES_FOR: ReadonlyMap<string, ReadonlySet<string>> = new Map(USERS.map((u) => [u.sub, new Set(u.approves_for)]));
const REGISTRY: DispatchPolicies = { "test-policy": { version: "1", content_type: "application/json", content: JSON.stringify({ id: "test-policy" }) } };
const ACCESS_DENIED = "IntentError access_denied";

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
    authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["worker"], ["alice", "bob", "dana"]),
    statusKey,
    statusKid: "af-status",
  });
  store = new TemplateStore();
});
const servers: Server[] = [];
afterAll(async () => {
  for (const s of servers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

/** The template body `approver` consents for `recipients`. */
const body = (approver: string, recipients: string[], ceiling: AuthorityEntry[]): CreateTemplateInput => ({
  template_version: "af-1",
  issuer: ISS,
  approver: { iss: ISS, sub: approver },
  ceiling,
  dispatch_policy: { id: "test-policy", version: "1" },
  dispatchers: ["orchestrator"],
  recipients: { subjects: recipients.map((sub) => ({ iss: ISS, sub })), agents: ["worker"] },
  per_instance_lifetime_s: 900,
  max_active: 10,
  rate_per_min: 30,
  review_cadence_s: 86400,
  approval_event_id: `af-consent-${++seq}`,
  expires_at: EXPIRES_AT,
});

/** The error's class and code, as a refusal names it. */
const refusalOf = (e: unknown) => `${e instanceof IntentError ? "IntentError" : (e as Error).name} ${(e as { code?: string; reason?: string }).code ?? (e as { reason?: string }).reason ?? ""}`;

/** What a consent did: whether it created the template, or the refusal. */
function consent(input: CreateTemplateInput, approvesFor: ReadonlyMap<string, ReadonlySet<string>> | null = APPROVES_FOR): { created: MissionTemplate } | { refused: string } {
  try {
    return {
      created: createTemplate(store, input, {
        ...kernel.authoritySourceOptions(),
        dispatchPolicies: REGISTRY,
        approverRoleSubs: ROLE,
        ...(approvesFor ? { approverApprovesFor: approvesFor } : {}),
      } as never),
    };
  } catch (e) {
    return { refused: refusalOf(e) };
  }
}
const created = (r: ReturnType<typeof consent>) => ("created" in r ? true : r.refused);

/**
 * A template as a consent before the approve-for check stored it: consented
 * by Bob for himself, then its Approver of record set to `approver` with the
 * commitment recomputed, as the earlier consent committed it.
 */
function preFix(approver: string, recipients: string[], ceiling: AuthorityEntry[]): MissionTemplate {
  const made = consent(body(recipients[0] as string, recipients, ceiling), new Map(recipients.map((r) => [r, new Set(recipients)])));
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

/** What a Dispatch for `subject` did: the committed instance's id, Subject and Approver, or the refusal. */
function dispatch(
  template: MissionTemplate,
  subject: string,
  // A member may be given as undefined, to withhold it (exactOptionalPropertyTypes).
  over: { [K in keyof DispatchInput]?: DispatchInput[K] | undefined } = {},
): { committed: { id: string; subject: string; approver: string | undefined } } | { refused: string } {
  try {
    const { mission } = dispatchFromTemplate(kernel, store, {
      templateId: template.id,
      dispatchEventId: `af-dispatch-${++seq}`,
      dispatcher: "orchestrator",
      intent: kernel.validateIntent(JSON.stringify({ goal: "Reconcile Acme", target_resources: [RESOURCE], expires_at: EXPIRES_AT })),
      subject: { iss: ISS, sub: subject },
      policyVersion: DERIVATION_POLICY.policy_version,
      dispatchPolicies: REGISTRY,
      approverRoleSubs: ROLE,
      approverApprovesFor: APPROVES_FOR,
      ...over,
    } as never);
    return { committed: { id: mission.id, subject: mission.subject.sub, approver: mission.approver?.sub } };
  } catch (e) {
    return { refused: refusalOf(e) };
  }
}

describe("approve-for authority at template consent (@spec mission#approval-event, mission-template#template-consent, D1497)", () => {
  it("refuses a consent whose Approver may not approve for a listed Subject, read or write, creating nothing", () => {
    const aliceForBob = body("alice", ["bob"], [READ]);
    const bobForDana = body("bob", ["dana"], [READ, WRITE]);
    const bobForAliceAndDana = body("bob", ["alice", "dana"], [READ]);
    expect({ aliceForBob: created(consent(aliceForBob)), bobForDana: created(consent(bobForDana)), bobForAliceAndDana: created(consent(bobForAliceAndDana)) }).toEqual({
      aliceForBob: ACCESS_DENIED,
      bobForDana: ACCESS_DENIED,
      bobForAliceAndDana: ACCESS_DENIED,
    });
    expect([aliceForBob, bobForDana, bobForAliceAndDana].map((b) => store.getByApprovalEvent(b.approval_event_id))).toEqual([undefined, undefined, undefined]);
  });

  it("control: consents a read and a write-bearing ceiling Bob approves for Alice, and a read-only ceiling Alice consents for herself; with no approve-for authority given, only a consent for the Approver itself", () => {
    expect({
      bobForAliceRead: created(consent(body("bob", ["alice"], [READ]))),
      bobForAliceWrite: created(consent(body("bob", ["alice"], [READ, WRITE]))),
      aliceForSelf: created(consent(body("alice", ["alice"], [READ]))),
      noneGiven: created(consent(body("bob", ["alice"], [READ]), null)),
      noneGivenSelf: created(consent(body("bob", ["bob"], [READ]), null)),
    }).toEqual({ bobForAliceRead: true, bobForAliceWrite: true, aliceForSelf: true, noneGiven: ACCESS_DENIED, noneGivenSelf: true });
  });
});

describe("approve-for authority at Dispatch, for a template stored before the check (@spec mission#approval-event, mission-template#dispatch, D1497)", () => {
  it("refuses an instance for a Subject its Approver of record may not approve for, creating nothing and leaving the stored template unchanged; a template Bob consented for Alice dispatches", () => {
    const t = preFix("alice", ["bob"], [READ]);
    const before = store.get(t.id);
    expect({ refused: dispatch(t, "bob"), missions: kernel.allMissions().length, stored: store.get(t.id) }).toEqual({ refused: { refused: ACCESS_DENIED }, missions: 0, stored: before });
    const made = consent(body("bob", ["alice"], [READ]));
    if (!("created" in made)) throw new Error(made.refused);
    expect(dispatch(made.created, "alice")).toEqual({ committed: { id: expect.any(String), subject: "alice", approver: "bob" } });
  });

  it("refuses an instance once the Approver of record no longer approves for the Subject, and with no approve-for authority given", () => {
    const made = consent(body("bob", ["alice"], [READ]));
    if (!("created" in made)) throw new Error(made.refused);
    expect({
      withdrawn: dispatch(made.created, "alice", { approverApprovesFor: new Map([["bob", new Set(["acme-accounts-payable"])]]) }),
      noneGiven: dispatch(made.created, "alice", { approverApprovesFor: undefined }),
      missions: kernel.allMissions().length,
    }).toEqual({ withdrawn: { refused: ACCESS_DENIED }, noneGiven: { refused: ACCESS_DENIED }, missions: 0 });
  });

  it("runs on the path that commits a new instance: a retried dispatch_event_id recovers the committed instance though the authority has been withdrawn since, and a new one is refused", () => {
    const made = consent(body("bob", ["alice"], [READ]));
    if (!("created" in made)) throw new Error(made.refused);
    const key = { dispatchEventId: "af-retry-committed" };
    const first = dispatch(made.created, "alice", key);
    if (!("committed" in first)) throw new Error(first.refused);
    const withdrawn = { approverApprovesFor: new Map<string, Set<string>>() };
    expect({ retried: dispatch(made.created, "alice", { ...key, ...withdrawn }), fresh: dispatch(made.created, "alice", withdrawn) }).toEqual({
      retried: { committed: first.committed },
      fresh: { refused: ACCESS_DENIED },
    });
  });
});

describe("approve-for authority at the template consent routes and the token endpoint (@spec mission#approval-event, mission-template#template-consent, mission-template#grant-type, D1497)", () => {
  const CLIENT = "af-dispatch-agent";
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

  const templateBody = (approver: string | undefined, recipients: string[], ceiling: AuthorityEntry[], event?: string) => {
    const { approval_event_id: _e, approver: _a, issuer: _i, ...rest } = body("bob", recipients, ceiling);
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

  const dispatchOf = (templateId: string, event: string) =>
    token({
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: templateId,
      mission_intent: JSON.stringify({ intent: { goal: "Reconcile Acme invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT } }),
      dispatch_event_id: event,
    });

  it("the administrative stand-in refuses Alice consenting a read template for Bob, and Bob a write-bearing one for Dana, 400 access_denied, creating nothing", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, approver, recipient, ceiling] of [
      ["aliceForBob", "alice", "bob", [READ]],
      ["bobForDana", "bob", "dana", [READ, WRITE]],
    ] as const) {
      const event = `af-admin-${label}`;
      const res = await post("/templates", templateBody(approver, [recipient], [...ceiling], event));
      outcomes[label] = { status: res.status, error: ((await res.json()) as { error?: string }).error, created: as.templateStore.getByApprovalEvent(event) };
    }
    expect(outcomes).toEqual({
      aliceForBob: { status: 400, error: "access_denied", created: undefined },
      bobForDana: { status: 400, error: "access_denied", created: undefined },
    });
  });

  it("the human consent refuses Alice for Bob and Bob for Dana, 403 access_denied, the proposal still pending and no template created", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, approver, recipient, ceiling] of [
      ["aliceForBob", "alice", "bob", [READ]],
      ["bobForDana", "bob", "dana", [READ, WRITE]],
    ] as const) {
      const proposed = await post("/templates/proposals", templateBody(undefined, [recipient], [...ceiling]));
      const { proposal_id: id } = (await proposed.json()) as { proposal_id: string };
      expect(proposed.status, label).toBe(201);
      const headers = browserApprovalHeaders(SESSIONS, id, { sub: approver }, "");
      const decided = await post(`/templates/proposals/${id}/decide`, { decision: "approve", render_revision: await renderedTemplateRevision(issuer, id, headers) }, headers);
      // The status first: a refusal answered in another shape fails here, on the assertion.
      expect(decided.status, label).toBe(403);
      const answer = (await decided.json()) as { error?: string };
      // Still pending: only a pending proposal takes a decision.
      const denied = await post(`/templates/proposals/${id}/decide`, { decision: "deny" }, headers);
      outcomes[label] = { error: answer.error, created: as.templateStore.getByApprovalEvent(`apev_${id}`), pending: [denied.status, await denied.json()] };
      expect(outcomes[label], label).toEqual({ error: "access_denied", created: undefined, pending: [200, { proposal_id: id, state: "denied" }] });
    }
  });

  it("the token endpoint dispatches no instance of a template stored before the check for a Subject its Approver may not approve for, and dispatches one Bob consented for Alice", async () => {
    const made = await post("/templates", templateBody("bob", ["bob"], [READ], "af-token-seed"));
    const { template_id: id } = (await made.json()) as { template_id: string };
    expect(made.status).toBe(201);
    // The stored shape the earlier consent produced: Alice its Approver of record, for Bob.
    const t = as.templateStore.get(id) as MissionTemplate;
    const hash = computeAnchor(MISSION_TEMPLATE_TYP, issuer, {
      template_version: t.template_version,
      ceiling: t.ceiling,
      dispatch_policy: t.dispatch_policy,
      dispatchers: t.dispatchers,
      recipients: t.recipients,
      per_instance_lifetime_s: t.per_instance_lifetime_s,
      max_active: t.max_active,
      rate_per_min: t.rate_per_min,
      review_cadence_s: t.review_cadence_s,
      approver: { iss: issuer, sub: "alice" },
      expires_at: t.expires_at,
    } as unknown as JsonValue);
    as.templateStore.db.prepare("UPDATE templates SET approver_sub = ?, template_hash = ? WHERE id = ?").run("alice", hash, id);
    const seeded = as.templateStore.get(id);
    const before = as.kernel.allMissions().length;
    const refused = await dispatchOf(id, "af-token-refused");
    expect({ error: refused.body.error, token: typeof refused.body.access_token, missions: as.kernel.allMissions().length - before, stored: as.templateStore.get(id) }).toEqual({
      error: "access_denied",
      token: "undefined",
      missions: 0,
      stored: seeded,
    });
    const authorized = await post("/templates", templateBody("bob", ["alice"], [READ], "af-token-authorized"));
    const { template_id: authorizedId } = (await authorized.json()) as { template_id: string };
    expect(authorized.status).toBe(201);
    const issued = await dispatchOf(authorizedId, "af-token-authorized-dispatch");
    expect([issued.status, typeof issued.body.access_token, (issued.body.mission_subject as { sub?: string } | undefined)?.sub]).toEqual([200, "string", "alice"]);
  });
});
