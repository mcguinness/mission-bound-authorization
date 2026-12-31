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
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, DERIVATION_POLICY, DEV_SERVICE_TOKEN, USERS } from "@mission/demo-data";
import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from "jose";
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
import { approverApprovesForSubjects } from "../src/kernel/template.js";
import { browserApprovalHeaders, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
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
/** The approve-for refusals and the retried-event refusal, their causes named (D1497 round 2). */
const FOR_LISTED = "IntentError access_denied: the Approver is not authorized to approve for a listed Subject";
const FOR_SELECTED = "IntentError access_denied: the Approver is not authorized to approve for the selected Subject";
const OTHER_APPROVER = "IntentError access_denied: the approval event was recorded for another Approver";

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

/** The error's class, code and description, as a refusal names it, so a refusal by another check never satisfies a case. */
const refusalOf = (e: unknown) =>
  `${e instanceof IntentError ? "IntentError" : (e as Error).name} ${(e as { code?: string; reason?: string }).code ?? (e as { reason?: string }).reason ?? ""}: ${(e as Error).message}`;

/** What a consent did: whether it created the template, or the refusal. */
function consent(input: CreateTemplateInput, approvesFor: ReadonlyMap<string, ReadonlySet<string>> | null = APPROVES_FOR): { created: MissionTemplate } | { refused: string } {
  try {
    return {
      created: createTemplate(store, input, {
        ...kernel.authoritySourceOptions(),
        dispatchPolicies: REGISTRY,
        approverRoleSubs: ROLE,
        approvalFloor: APPROVAL_FLOOR,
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
      approvalFloor: APPROVAL_FLOOR,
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
      aliceForBob: FOR_LISTED,
      bobForDana: FOR_LISTED,
      bobForAliceAndDana: FOR_LISTED,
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
    }).toEqual({ bobForAliceRead: true, bobForAliceWrite: true, aliceForSelf: true, noneGiven: FOR_LISTED, noneGivenSelf: true });
  });
});

describe("approve-for authority at Dispatch, for a template stored before the check (@spec mission#approval-event, mission-template#dispatch, D1497)", () => {
  it("refuses an instance for a Subject its Approver of record may not approve for, creating nothing and leaving the stored template unchanged; a template Bob consented for Alice dispatches", () => {
    const t = preFix("alice", ["bob"], [READ]);
    const before = store.get(t.id);
    expect({ refused: dispatch(t, "bob"), missions: kernel.allMissions().length, stored: store.get(t.id) }).toEqual({ refused: { refused: FOR_SELECTED }, missions: 0, stored: before });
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
    }).toEqual({ withdrawn: { refused: FOR_SELECTED }, noneGiven: { refused: FOR_SELECTED }, missions: 0 });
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
      fresh: { refused: FOR_SELECTED },
    });
  });
});

describe("the template approve-for check passes a listed Subject only as the Mission path does: of the Approver's issuer, known where the known Subjects are given, and the Approver itself or one it approves for (@spec mission#approval-event, mission-template#template-consent, D1497 round 2)", () => {
  const OTHER = "https://other.example";
  // The predicate, called with the known Subjects as a fourth argument where given.
  const passes = (approver: string, subjects: Array<[string, string]>, approvesFor: ReadonlyMap<string, ReadonlySet<string>> | undefined, known?: ReadonlySet<string>) =>
    (approverApprovesForSubjects as unknown as (...a: unknown[]) => boolean)(
      { iss: ISS, sub: approver },
      subjects.map(([iss, sub]) => ({ iss, sub })),
      approvesFor,
      ...(known ? [known] : []),
    );

  it("refuses a Subject of another issuer, whatever the approve-for sets say, alone or beside one of its own", () => {
    expect({
      foreignNoSets: passes("alice", [[OTHER, "bob"]], new Map()),
      foreignNamedInSet: passes("bob", [[OTHER, "alice"]], APPROVES_FOR),
      foreignBesideOwn: passes("bob", [[ISS, "alice"], [OTHER, "alice"]], APPROVES_FOR),
      foreignSelfName: passes("bob", [[OTHER, "bob"]], APPROVES_FOR),
      ownInSet: passes("bob", [[ISS, "alice"]], APPROVES_FOR),
      ownSelf: passes("alice", [[ISS, "alice"]], undefined),
    }).toEqual({ foreignNoSets: false, foreignNamedInSet: false, foreignBesideOwn: false, foreignSelfName: false, ownInSet: true, ownSelf: true });
  });

  it("refuses a Subject outside the known Subjects where they are given, the Approver itself included, and passes one inside them", () => {
    const bobForDana = new Map([["bob", new Set(["alice", "dana"])]]);
    expect({
      unknown: passes("bob", [[ISS, "dana"]], bobForDana, new Set(["alice", "bob"])),
      unknownSelf: passes("bob", [[ISS, "bob"]], bobForDana, new Set(["alice", "dana"])),
      known: passes("bob", [[ISS, "dana"]], bobForDana, new Set(["alice", "bob", "dana"])),
      notGiven: passes("bob", [[ISS, "dana"]], bobForDana),
    }).toEqual({ unknown: false, unknownSelf: false, known: true, notGiven: true });
  });

  it("consent and Dispatch read the known Subjects where given: a consent, and a new instance, for a Subject the Approver approves for but no known Subject is refused access_denied, creating nothing", () => {
    const bobForDana = new Map([["bob", new Set(["alice", "dana"])]]);
    const known = new Set(["alice", "bob"]);
    const input = body("bob", ["dana"], [READ]);
    let consented: string;
    try {
      createTemplate(store, input, {
        ...kernel.authoritySourceOptions(),
        dispatchPolicies: REGISTRY,
        approverRoleSubs: ROLE,
        approverApprovesFor: bobForDana,
        knownSubjects: known,
      } as never);
      consented = "created";
    } catch (e) {
      consented = refusalOf(e);
    }
    // A template Bob consented for Dana with no known Subjects given, dispatched where they are.
    const seeded = consent(body("bob", ["dana"], [READ]), bobForDana);
    if (!("created" in seeded)) throw new Error(`seed consent refused: ${seeded.refused}`);
    const before = kernel.allMissions().length;
    const dispatched = dispatch(seeded.created, "dana", { approverApprovesFor: bobForDana, knownSubjects: known } as never);
    expect({ consented, stored: store.getByApprovalEvent(input.approval_event_id), dispatched, missions: kernel.allMissions().length - before }).toEqual({
      consented: FOR_LISTED,
      stored: undefined,
      dispatched: { refused: FOR_SELECTED },
      missions: 0,
    });
    // Control: with Dana known, both pass.
    expect("committed" in dispatch(seeded.created, "dana", { approverApprovesFor: bobForDana, knownSubjects: new Set(["alice", "bob", "dana"]) } as never)).toBe(true);
  });

  it("keeps the namespace refusals' answers: a consent by an Approver of another issuer or listing a Subject of another issuer, and a Dispatch selecting one, are refused by the namespace check as before, not by the approve-for check", () => {
    const thrown = (fn: () => unknown) => {
      try {
        fn();
        return "not refused";
      } catch (e) {
        return `${(e as Error).constructor.name} ${(e as { code?: string }).code ?? "-"} ${(e as Error).message}`;
      }
    };
    const options = { ...kernel.authoritySourceOptions(), dispatchPolicies: REGISTRY, approverRoleSubs: ROLE, approverApprovesFor: APPROVES_FOR } as never;
    const foreignApprover = { ...body("bob", ["alice"], [READ]), approver: { iss: OTHER, sub: "bob" } };
    const foreignListed = { ...body("bob", ["alice"], [READ]), recipients: { subjects: [{ iss: OTHER, sub: "alice" }], agents: ["worker"] } };
    const made = consent(body("bob", ["alice"], [READ]));
    if (!("created" in made)) throw new Error(`seed consent refused: ${made.refused}`);
    const foreignSelected = thrown(() =>
      dispatchFromTemplate(kernel, store, {
        templateId: made.created.id,
        dispatchEventId: `af-dispatch-${++seq}`,
        dispatcher: "orchestrator",
        intent: kernel.validateIntent(JSON.stringify({ goal: "Reconcile Acme", target_resources: [RESOURCE], expires_at: EXPIRES_AT })),
        subject: { iss: OTHER, sub: "alice" },
        policyVersion: DERIVATION_POLICY.policy_version,
        dispatchPolicies: REGISTRY,
        approverRoleSubs: ROLE,
        approverApprovesFor: APPROVES_FOR,
      } as never),
    );
    expect({
      foreignApprover: thrown(() => createTemplate(store, foreignApprover, options)),
      foreignListed: thrown(() => createTemplate(store, foreignListed, options)),
      foreignSelected,
    }).toEqual({
      foreignApprover: "TemplateError - the approver is not a principal of this deployment's issuer namespace",
      foreignListed: "TemplateError - the subject is not a principal of this deployment's issuer namespace",
      foreignSelected: "IntentError access_denied the subject is not a principal of this deployment's issuer namespace",
    });
  });
});

describe("a consent retried under an approval event is the same Approver's, or refused (@spec mission#approval-event, mission-template#template-consent, #829, D1497 round 2)", () => {
  it("returns the template to its own Approver's retry, and refuses another Approver's retry under the same approval event access_denied, handing back nothing and creating nothing", () => {
    const first = body("bob", ["alice"], [READ]);
    const made = consent(first);
    if (!("created" in made)) throw new Error(`seed consent refused: ${made.refused}`);
    const retried = consent({ ...first });
    // Dana retries Bob's approval event with Dana as the Approver: no approve-for check runs before the idempotency return.
    const other = consent({ ...first, approver: { iss: ISS, sub: "dana" } });
    expect({
      retried: "created" in retried ? retried.created.id === made.created.id : retried.refused,
      other: "created" in other ? `handed ${other.created.approver.sub}'s template` : other.refused,
      stored: store.getByApprovalEvent(first.approval_event_id)?.approver.sub,
    }).toEqual({ retried: true, other: OTHER_APPROVER, stored: "bob" });
  });

  it("refuses the other Approver where the approval event's template is created between the idempotency read and the write, handing back nothing", () => {
    const first = body("bob", ["alice"], [READ]);
    const made = consent(first);
    if (!("created" in made)) throw new Error(`seed consent refused: ${made.refused}`);
    // A store whose idempotency read misses once, as if another consent wrote the event concurrently.
    let missed = false;
    const racing = Object.create(store, {
      getByApprovalEvent: {
        value: (event: string) => {
          if (!missed) {
            missed = true;
            return undefined;
          }
          return store.getByApprovalEvent(event);
        },
      },
    }) as TemplateStore;
    // Alice, consenting a read for herself, passes every check before the write.
    let outcome: string;
    try {
      const t = createTemplate(racing, { ...body("alice", ["alice"], [READ]), approval_event_id: first.approval_event_id }, {
        ...kernel.authoritySourceOptions(),
        dispatchPolicies: REGISTRY,
        approverRoleSubs: ROLE,
        approvalFloor: APPROVAL_FLOOR,
        approverApprovesFor: APPROVES_FOR,
      } as never);
      outcome = `handed ${t.approver.sub}'s template`;
    } catch (e) {
      outcome = refusalOf(e);
    }
    expect({ missed, outcome, stored: store.getByApprovalEvent(first.approval_event_id)?.approver.sub }).toEqual({ missed: true, outcome: OTHER_APPROVER, stored: "bob" });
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
      // Zed is a principal the catalog resolves but no known Subject of the
      // deployment (identity.json or a source's principals), and Bob's
      // approve-for set names Zed beside identity.json's (D1497 round 2).
      authoritySources: {
        ...AUTHORITY_SOURCES,
        humanPrincipals: [...(AUTHORITY_SOURCES.humanPrincipals ?? []), "zed"],
        entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT] } : e)),
      },
      approverApprovesFor: new Map(USERS.map((u) => [u.sub, new Set([...u.approves_for, ...(u.sub === "bob" ? ["zed"] : [])])])),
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
      const answer = (await res.json()) as { error?: string; error_description?: string };
      outcomes[label] = { status: res.status, error: answer.error, description: answer.error_description, created: as.templateStore.getByApprovalEvent(event) };
    }
    // The description names the approve-for check, so a refusal by another check fails here.
    expect(outcomes).toEqual({
      aliceForBob: { status: 400, error: "access_denied", description: "the Approver is not authorized to approve for a listed Subject", created: undefined },
      bobForDana: { status: 400, error: "access_denied", description: "the Approver is not authorized to approve for a listed Subject", created: undefined },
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
      // The consent page renders this Approver nothing and keeps no revision (D1497 round 2), so the decision names none it holds.
      const decided = await post(`/templates/proposals/${id}/decide`, { decision: "approve", render_revision: "none-rendered" }, headers);
      // The status first: a refusal answered in another shape fails here, on the assertion.
      expect(decided.status, label).toBe(403);
      const answer = (await decided.json()) as { error?: string; error_description?: string };
      // Still pending: only a pending proposal takes a decision.
      const denied = await post(`/templates/proposals/${id}/decide`, { decision: "deny" }, headers);
      outcomes[label] = { error: answer.error, description: answer.error_description, created: as.templateStore.getByApprovalEvent(`apev_${id}`), pending: [denied.status, await denied.json()] };
      expect(outcomes[label], label).toEqual({ error: "access_denied", description: "the Approver is not authorized to approve for a listed Subject", created: undefined, pending: [200, { proposal_id: id, state: "denied" }] });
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
    expect({ error: refused.body.error, description: refused.body.error_description, token: typeof refused.body.access_token, missions: as.kernel.allMissions().length - before, stored: as.templateStore.get(id) }).toEqual({
      error: "access_denied",
      description: "the Approver is not authorized to approve for the selected Subject",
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

  it("the routes and the token endpoint read the deployment's known Subjects: Bob, whose approve-for set names Zed, a principal the catalog resolves but no known Subject, consents no template for Zed at the stand-in (400) or the human route (403), access_denied, and the token endpoint dispatches no instance for Zed of a template stored before the check", async () => {
    const standIn = await post("/templates", templateBody("bob", ["zed"], [READ], "af-known-admin"));
    const proposed = await post("/templates/proposals", templateBody(undefined, ["zed"], [READ]));
    const { proposal_id: id } = (await proposed.json()) as { proposal_id: string };
    expect(proposed.status).toBe(201);
    const headers = browserApprovalHeaders(SESSIONS, id, { sub: "bob" }, "");
    // The consent page renders Bob nothing here and keeps no revision (D1497 round 2), so the decision names none it holds.
    const decided = await post(`/templates/proposals/${id}/decide`, { decision: "approve", render_revision: "none-rendered" }, headers);
    // A template Bob consented for Zed before the check, stored as the stand-in stores it.
    const seeded = createTemplate(as.templateStore, templateBody("bob", ["zed"], [READ], "af-known-seed") as unknown as CreateTemplateInput, {
      ...as.kernel.authoritySourceOptions(),
      resourceContracts: as.kernel.resourceContracts(),
      deploymentTypes: as.kernel.deploymentTypes(),
      dispatchPolicies: REGISTRY,
      entryAudiences: (entries: AuthorityEntry[]) => as.kernel.mappedEntryAudiences(entries),
      ceilingChildMaxima: (entries: AuthorityEntry[]) => as.kernel.establishedChildMaxima(entries),
      approverRoleSubs: ROLE,
      approverApprovesFor: new Map([["bob", new Set(["zed"])]]),
    } as never);
    const before = as.kernel.allMissions().length;
    const dispatched = await dispatchOf(seeded.id, "af-known-dispatch");
    expect({
      standIn: [standIn.status, await standIn.json(), as.templateStore.getByApprovalEvent("af-known-admin")],
      human: [decided.status, await decided.json(), as.templateStore.getByApprovalEvent(`apev_${id}`)],
      dispatched: [dispatched.body.error, dispatched.body.error_description, typeof dispatched.body.access_token, as.kernel.allMissions().length - before],
    }).toEqual({
      standIn: [400, { error: "access_denied", error_description: "the Approver is not authorized to approve for a listed Subject" }, undefined],
      human: [403, { error: "access_denied", error_description: "the Approver is not authorized to approve for a listed Subject" }, undefined],
      dispatched: ["access_denied", "the Approver is not authorized to approve for the selected Subject", "undefined", 0],
    });
  });

  it("a consent listing a Subject of another issuer is refused by the namespace check as before, 400 invalid_request, at the stand-in and the human route, creating nothing and leaving the proposal pending", async () => {
    const foreign = (b: ReturnType<typeof templateBody>) => ({ ...b, recipients: { ...b.recipients, subjects: [{ iss: "https://other.example", sub: "alice" }] } });
    const standIn = await post("/templates", foreign(templateBody("bob", ["alice"], [READ], "af-foreign-admin")));
    const proposed = await post("/templates/proposals", foreign(templateBody(undefined, ["alice"], [READ])));
    const { proposal_id: id } = (await proposed.json()) as { proposal_id: string };
    expect(proposed.status).toBe(201);
    const headers = browserApprovalHeaders(SESSIONS, id, { sub: "bob" }, "");
    // The consent page renders Bob nothing here and keeps no revision (D1497 round 2), so the decision names none it holds.
    const decided = await post(`/templates/proposals/${id}/decide`, { decision: "approve", render_revision: "none-rendered" }, headers);
    const denied = await post(`/templates/proposals/${id}/decide`, { decision: "deny" }, headers);
    expect({
      standIn: [standIn.status, await standIn.json(), as.templateStore.getByApprovalEvent("af-foreign-admin")],
      human: [decided.status, await decided.json(), as.templateStore.getByApprovalEvent(`apev_${id}`)],
      pending: denied.status,
    }).toEqual({
      standIn: [400, { error: "invalid_request", error_description: "the subject is not a principal of this deployment's issuer namespace" }, undefined],
      human: [400, { error: "invalid_request", error_description: "the subject is not a principal of this deployment's issuer namespace" }, undefined],
      pending: 200,
    });
  });

  it("the administrative stand-in hands Bob's retry of his approval event his template, and refuses Dana's retry of it 400 access_denied, handing back no template", async () => {
    const event = "af-retry-admin";
    const first = await post("/templates", templateBody("bob", ["alice"], [READ], event));
    const { template_id: id } = (await first.json()) as { template_id: string };
    expect(first.status).toBe(201);
    const bobAgain = await post("/templates", templateBody("bob", ["alice"], [READ], event));
    const dana = await post("/templates", templateBody("dana", ["alice"], [READ], event));
    const danaBody = (await dana.json()) as { error?: string; error_description?: string; template_id?: string };
    expect({
      bobAgain: [bobAgain.status, ((await bobAgain.json()) as { template_id?: string }).template_id === id],
      dana: [dana.status, danaBody.error, danaBody.error_description, danaBody.template_id],
      stored: as.templateStore.getByApprovalEvent(event)?.approver.sub,
    }).toEqual({ bobAgain: [201, true], dana: [400, "access_denied", "the approval event was recorded for another Approver", undefined], stored: "bob" });
  });

  it("the consent page refuses a viewer the decision would refuse, 403 with a notice carrying nothing of the request and no render revision kept: Alice for Bob and Bob for Dana (approve-for), Alice for herself write-bearing (D37); Bob for Alice renders the consent with a revision", async () => {
    const view = async (approver: string, recipients: string[], ceiling: AuthorityEntry[]) => {
      const proposed = await post("/templates/proposals", templateBody(undefined, recipients, ceiling));
      const { proposal_id: id } = (await proposed.json()) as { proposal_id: string };
      expect(proposed.status).toBe(201);
      const { "content-type": _type, "x-csrf-token": _csrf, ...rendering } = browserApprovalHeaders(SESSIONS, id, { sub: approver }, "");
      const page = await fetch(`${issuer}/templates/proposals/${id}`, { headers: rendering });
      const html = await page.text();
      return {
        status: page.status,
        revision: page.headers.get("x-approval-render-revision") !== null,
        // Anything of the request: its ceiling, resource, action or a decision control.
        shows: [RESOURCE, "payments:invoice.read", "template-ceiling", 'name="decision"', "dispatch-bounds", "render_revision"].filter((t) => html.includes(t)),
        notice: html.match(/<p class="consent-refused">([^<]*)<\/p>/)?.[1],
      };
    };
    expect({
      aliceForBob: await view("alice", ["bob"], [READ]),
      bobForDana: await view("bob", ["dana"], [READ, WRITE]),
      aliceForSelfWrite: await view("alice", ["alice"], [READ, WRITE]),
    }).toEqual({
      aliceForBob: { status: 403, revision: false, shows: [], notice: "the Approver is not authorized to approve for a listed Subject" },
      bobForDana: { status: 403, revision: false, shows: [], notice: "the Approver is not authorized to approve for a listed Subject" },
      aliceForSelfWrite: { status: 403, revision: false, shows: [], notice: "write-bearing missions require a distinct approver" },
    });
    const allowed = await view("bob", ["alice"], [READ]);
    expect([allowed.status, allowed.revision, allowed.shows.includes("template-ceiling"), allowed.shows.includes('name="decision"')]).toEqual([200, true, true, true]);
  });
  describe("the Subject of a Dispatch is the template's sole listed Subject, never the Approver and never Dispatcher input (@spec mission-template#the-mission-template, mission-template#dispatch, D1498)", () => {
    const counts = (templateId: string, event: string) => ({
      missions: as.kernel.allMissions().length,
      dispatches: as.templateStore.dispatchesSince(templateId, "1970-01-01T00:00:00.000Z"),
      reserved: as.creationIdempotency.find(CLIENT, event) !== undefined,
    });

    it("refuses a Dispatch of a template listing several Subjects recipient_not_allowed, read-only or write-bearing, committing, counting and reserving nothing, and answers a repeat alike; a template listing one Subject dispatches for it", async () => {
      const outcomes: Record<string, unknown> = {};
      for (const [label, subjects, ceiling] of [
        // Bob, the Approver, is listed: the Approver fallback would select him.
        ["severalRead", ["alice", "bob"], [READ]],
        ["severalWrite", ["alice", "acme-accounts-payable"], [READ, WRITE]],
      ] as const) {
        const made = await post("/templates", templateBody("bob", [...subjects], [...ceiling], `ss-${label}`));
        const { template_id: id } = (await made.json()) as { template_id: string };
        expect(made.status, label).toBe(201);
        const event = `ss-dispatch-${label}`;
        const before = counts(id, event);
        const first = await dispatchOf(id, event);
        const repeat = await dispatchOf(id, event);
        outcomes[label] = {
          first: [first.status, first.body.error, first.body.mission_denial_reason, typeof first.body.access_token],
          repeat: [repeat.status, repeat.body.error, repeat.body.mission_denial_reason, typeof repeat.body.access_token],
          before,
          after: counts(id, event),
        };
      }
      const refused = [403, "access_denied", "recipient_not_allowed", "undefined"];
      const nothing = { missions: expect.any(Number), dispatches: 0, reserved: false };
      expect(outcomes).toEqual({
        severalRead: { first: refused, repeat: refused, before: nothing, after: nothing },
        severalWrite: { first: refused, repeat: refused, before: nothing, after: nothing },
      });
      for (const label of ["severalRead", "severalWrite"]) {
        const o = outcomes[label] as { before: { missions: number }; after: { missions: number } };
        expect(o.after.missions, label).toBe(o.before.missions);
      }
      const single = await post("/templates", templateBody("bob", ["alice"], [READ], "ss-single"));
      const { template_id: singleId } = (await single.json()) as { template_id: string };
      const dispatched = await dispatchOf(singleId, "ss-dispatch-single");
      expect([dispatched.status, as.kernel.get(dispatched.body.mission_id as string)?.subject]).toEqual([200, { iss: issuer, sub: "alice" }]);
    });

    it("recovers a Dispatch committed for a template listing several Subjects (as the Approver fallback committed it): the retry under its dispatch_event_id returns the recorded instance and commits no other", async () => {
      const made = await post("/templates", templateBody("bob", ["alice", "bob"], [READ], "ss-recover"));
      const { template_id: id } = (await made.json()) as { template_id: string };
      expect(made.status).toBe(201);
      const event = "ss-dispatch-recover";
      // The instance the Approver fallback committed: the same Dispatcher, key, event id and Intent the retry presents, Bob as its Subject.
      const seeded = dispatchFromTemplate(as.kernel, as.templateStore, {
        templateId: id,
        dispatchEventId: event,
        dispatcher: CLIENT,
        idempotency: as.creationIdempotency,
        presenterJkt: await calculateJwkThumbprint(await exportJWK(dpop.publicKey)),
        dispatchPolicies: REGISTRY,
        intent: as.kernel.validateSubmission(JSON.stringify({ intent: { goal: "Reconcile Acme invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT } })).intent,
        subject: { iss: issuer, sub: "bob" },
        policyVersion: DERIVATION_POLICY.policy_version,
        approverRoleSubs: ROLE,
        approvalFloor: APPROVAL_FLOOR,
      } as DispatchInput);
      const before = as.kernel.allMissions().length;
      const retry = await dispatchOf(id, event);
      expect({
        status: retry.status,
        error: retry.body.error,
        mission: retry.body.mission_id,
        subject: as.kernel.get(seeded.mission.id)?.subject,
        committed: as.kernel.allMissions().length - before,
      }).toEqual({ status: 200, error: undefined, mission: seeded.mission.id, subject: { iss: issuer, sub: "bob" }, committed: 0 });
    });
  });
});
