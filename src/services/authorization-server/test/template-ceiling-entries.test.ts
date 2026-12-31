/**
 * @spec resource-access#entry-validation, resource-access#resource-contract,
 * mission#other-types (D1494): the entries a template ceiling may carry, at
 * the service-token admin plane (POST /templates), and what a dispatch
 * derives from them.
 *
 * An operation-based (`mission_resource_access`) ceiling entry naming no
 * action is refused `invalid_authorization_details` at creation by the rule
 * proposal intake applies, and nothing is stored. An entry of a type the
 * deployment registers may omit `actions` (RFC 9396 Section 2.2) and is left
 * to its own definition.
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
  AUTHORITY_SOURCES,
  CANONICAL_RESOURCE,
  DEMO_DISPATCH_POLICIES,
  DERIVATION_POLICY,
  demoReconciliationTemplate,
  DEV_SERVICE_TOKEN,
} from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { buildAuthorizationServer, type BuiltAs, DispatchError, dispatchFromTemplate } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
/** The reports resource, in the demo template's ceiling, which no contract declaration covers. */
const REPORTS = "http://localhost:4410/api";
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const CLIENT = "template-entries-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
/** A deployment-defined type keyed by `resource`, whose definition admits any entry, one naming no action included. */
const TYPE = "urn:example:limits:records";
/** A resource with no contract and no catalog action. */
const HR = "http://localhost:4499/mcp";
const HR_ENTRY = { type: TYPE, resource: HR, actions: ["records:item.read"], delegation: { max_depth: "two" } };
/** Entries of the type naming no action, empty and absent, which the policy ceiling holds too. */
const HR_EMPTY = { type: TYPE, resource: "http://localhost:4498/mcp", actions: [] };
const HR_ABSENT = { type: TYPE, resource: "http://localhost:4497/mcp" };

let server: Server;
let issuer: string;
let as: BuiltAs;
let clientKey: CryptoKey;
let dpop: CryptoKeyPair;
let seq = 0;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const keys = await generateKeyPair("ES256", { extractable: true });
  clientKey = keys.privateKey;
  dpop = await generateKeyPair("ES256", { extractable: true });
  const ceiling = [...DERIVATION_POLICY.ceiling, HR_ENTRY, HR_EMPTY, HR_ABSENT];
  as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    additionalAuthorizationDetailsTypes: { [TYPE]: { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true } },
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
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
        authorization_details_types: ["mission_resource_access", TYPE],
      },
    ],
  } as never);
  server.on("request", as.provider.callback());
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  controlledClock.restore();
});

/** The client's assertion of its key, for the token endpoint and PAR. */
const clientAssertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);

/** POST /token as the client with a DPoP proof, retrying once with a server nonce: the status and the body, JSON where it parses. */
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
        client_assertion: await clientAssertion(),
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

/** POST /templates on the service-token admin plane: the status, the body's error and template id, and its text. */
async function createTemplate(body: Record<string, unknown>): Promise<{ status: number; error?: string; template_id?: string; text: string }> {
  const res = await fetch(`${issuer}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  try {
    const parsed = JSON.parse(text) as { error?: string; template_id?: string };
    return { status: res.status, ...parsed, text };
  } catch {
    return { status: res.status, error: text.slice(0, 60), text };
  }
}

/** A dispatch under `templateId` for an Intent targeting `targets`. */
const dispatch = (templateId: string, targets: string[]) =>
  token({
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id: templateId,
    mission_intent: JSON.stringify({ intent: { goal: "Reconcile Acme records", target_resources: targets, expires_at: EXPIRES_AT } }),
    dispatch_event_id: `template-entries-evt-${seq++}`,
  });

/** The demo read-only reconciliation template, dispatched by this file's client, under a fresh approval event. */
const readOnlyTemplateBody = (): Record<string, unknown> => ({
  ...demoReconciliationTemplate(issuer),
  dispatchers: [CLIENT],
  approval_event_id: `template-entries-${seq++}`,
});

/**
 * Recipients for Alice, whom Bob, holding the approver role, consents for: a
 * ceiling entry naming no action may write, so its Approver is not its
 * Subject (D37, D1497).
 */
const forAlice = () => ({ recipients: { subjects: [{ iss: issuer, sub: "alice" }], agents: ["subagent-invoice-extractor"] } });

const detailsOf = (jwt: unknown): unknown => decodeJwt(jwt as string).authorization_details;

describe("an operation-based template ceiling entry naming no action is refused at POST /templates (@spec resource-access#entry-validation, resource-access#resource-contract, D1494)", () => {
  it("refuses invalid_authorization_details a template whose ceiling entry names no action, at a resource with a resource contract and at one without, and creates no template (D1494)", async () => {
    const outcomes: Record<string, unknown> = {};
    const said: string[] = [];
    for (const [where, resource] of [
      ["contracted", RESOURCE],
      ["uncontracted", REPORTS],
    ] as const) {
      for (const [label, actions] of [
        ["absent", undefined],
        ["empty", []],
      ] as const) {
        const body = readOnlyTemplateBody();
        const ceiling = (body.ceiling as Record<string, unknown>[]).map((e) => {
          if (e.resource !== resource) return e;
          const { actions: _named, ...rest } = e;
          return actions === undefined ? rest : { ...rest, actions };
        });
        expect(ceiling.filter((e) => e.resource === resource)).toHaveLength(1);
        const created = await createTemplate({ ...body, ceiling });
        said.push(`${where} ${label}: ${created.status} ${created.text.slice(0, 200)}`);
        const stored = as.templateStore.getByApprovalEvent(body.approval_event_id as string);
        let dispatched: unknown = null;
        if (stored) {
          const d = await dispatch(stored.id, [RESOURCE, REPORTS]);
          said.push(`${where} ${label} dispatch: ${d.status} ${JSON.stringify(d.status === 200 ? detailsOf(d.body.access_token) : d.body).slice(0, 200)}`);
          dispatched = [d.status, d.body.error];
        }
        outcomes[`${where} ${label}`] = { created: [created.status, created.error], stored: stored !== undefined, dispatched };
      }
    }
    const refused = { created: [400, "invalid_authorization_details"], stored: false, dispatched: null };
    expect(outcomes, said.join("\n")).toEqual({
      "contracted absent": refused,
      "contracted empty": refused,
      "uncontracted absent": refused,
      "uncontracted empty": refused,
    });
  });
});

describe("a template ceiling entry of a deployment-defined type naming no action is left to its own definition (@spec mission#other-types, resource-access#entry-validation, RFC 9396 Section 2.2, D1494)", () => {
  it("is not refused by the mission_resource_access actions rule at POST /templates, and a dispatch derives only what the ceiling's other entry grants, never a 500, whether its actions are absent or empty", async () => {
    const outcomes: Record<string, unknown> = {};
    const said: string[] = [];
    for (const [label, entry] of [
      ["absent actions", { type: TYPE, resource: HR }],
      ["empty actions", { type: TYPE, resource: HR, actions: [] }],
    ] as const) {
      const created = await createTemplate({ ...readOnlyTemplateBody(), ...forAlice(), ceiling: [entry, HR_ENTRY] });
      said.push(`${label}: ${created.status} ${created.text.slice(0, 240)}`);
      let dispatched: unknown = null;
      if (created.template_id !== undefined) {
        const d = await dispatch(created.template_id, [HR]);
        said.push(`${label} dispatch: ${d.status} ${JSON.stringify(d.body).slice(0, 240)}`);
        dispatched = [d.status, d.body.error, d.status === 200 ? detailsOf(d.body.access_token) : undefined];
      }
      outcomes[label] = { created: [created.status, created.error, created.template_id === undefined ? undefined : "created"], dispatched };
    }
    const leftAsItStands = { created: [201, undefined, "created"], dispatched: [200, undefined, [HR_ENTRY]] };
    expect(outcomes, said.join("\n")).toEqual({ "absent actions": leftAsItStands, "empty actions": leftAsItStands });
  });
});

describe("a deployment-defined entry naming no action that both the policy ceiling and the template ceiling hold is never held by a dispatched instance (@spec mission-template#dispatch, mission-template#prohibited-classes, mission#other-types, D1435, D1494)", () => {
  it("refuses the dispatch as one that may carry a prohibited action, issuing no token and committing no instance, whether the entry's actions are empty or absent", async () => {
    const outcomes: Record<string, unknown> = {};
    const said: string[] = [];
    for (const [label, entry] of [
      ["empty actions", HR_EMPTY],
      ["absent actions", HR_ABSENT],
    ] as const) {
      const created = await createTemplate({ ...readOnlyTemplateBody(), ...forAlice(), ceiling: [entry, HR_ENTRY] });
      expect(created.status, created.text.slice(0, 200)).toBe(201);
      const d = await dispatch(created.template_id as string, [entry.resource]);
      said.push(`${label} dispatch: ${d.status} ${JSON.stringify(d.body).slice(0, 240)}`);
      const instances = as.kernel
        .allMissions()
        .filter((m) => (m.approval_basis as { activation?: { template_id?: string } } | undefined)?.activation?.template_id === created.template_id)
        .map((m) => m.authority_set);
      said.push(`${label} instances: ${JSON.stringify(instances)}`);
      outcomes[label] = { dispatched: [d.status, d.body.error, d.body.mission_denial_reason], token: d.body.access_token !== undefined, instances };
    }
    const refused = {
      dispatched: [400, "invalid_request", "dispatch_prohibited_class"],
      token: false,
      instances: [],
    };
    expect(outcomes, said.join("\n")).toEqual({ "empty actions": refused, "absent actions": refused });
  });

  it("refuses it whatever the deployment's dispatch-prohibited list, an empty one included, committing no instance", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, entry] of [
      ["empty actions", HR_EMPTY],
      ["absent actions", HR_ABSENT],
    ] as const) {
      const created = await createTemplate({ ...readOnlyTemplateBody(), ...forAlice(), ceiling: [entry, HR_ENTRY] });
      expect(created.status, created.text.slice(0, 200)).toBe(201);
      const template = created.template_id as string;
      let answer: unknown;
      try {
        const { mission } = dispatchFromTemplate(as.kernel, as.templateStore, {
          templateId: template,
          dispatchEventId: `template-entries-kernel-${seq++}`,
          dispatcher: CLIENT,
          intent: { goal: "Reconcile Acme records", target_resources: [entry.resource], expires_at: EXPIRES_AT },
          subject: { iss: issuer, sub: "alice" },
          policyVersion: DERIVATION_POLICY.policy_version,
          dispatchPolicies: DEMO_DISPATCH_POLICIES,
          dispatchProhibitedActions: [],
        });
        answer = { committed: mission.authority_set };
      } catch (e) {
        answer = e instanceof DispatchError ? { refused: e.reason } : { threw: `${(e as Error).name}: ${(e as Error).message}` };
      }
      outcomes[label] = answer;
    }
    expect(outcomes).toEqual({ "empty actions": { refused: "dispatch_prohibited_class" }, "absent actions": { refused: "dispatch_prohibited_class" } });
  });
});

describe("a template ceiling entry's type is one the deployment supports, as at proposal intake (@spec mission#other-types, mission#authority-proposal, D1494)", () => {
  /** What PAR answers for a proposal carrying `entry` alone: the proposal intake's refusal. */
  async function intakeAnswer(entry: Record<string, unknown>): Promise<[number, unknown, unknown]> {
    const res = await fetch(`${issuer}/request`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: CLIENT,
        response_type: "code",
        redirect_uri: REDIRECT_URI,
        resource: RESOURCE,
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
        mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT } }),
        authorization_details: JSON.stringify([entry]),
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    return [res.status, body.error, body.error_description];
  }

  it("refuses invalid_authorization_details, with the intake's description, a ceiling entry with no type, a misspelled type or a type the deployment does not register, naming actions or not, and creates no template", async () => {
    const cases: Array<[string, Record<string, unknown>]> = [
      ["no type, no actions", { resource: RESOURCE }],
      ["no type, actions", { resource: RESOURCE, actions: ["payments:invoice.read"] }],
      ["misspelled type, no actions", { type: "mission_resource_acess", resource: RESOURCE }],
      ["misspelled type, actions", { type: "mission_resource_acess", resource: RESOURCE, actions: ["payments:invoice.read"] }],
      ["unregistered type, no actions", { type: "https://x.example/types/unregistered", resource: RESOURCE }],
      ["unregistered type, actions", { type: "https://x.example/types/unregistered", resource: RESOURCE, actions: ["payments:invoice.read"] }],
    ];
    const outcomes: Record<string, unknown> = {};
    const expected: Record<string, unknown> = {};
    const said: string[] = [];
    for (const [label, entry] of cases) {
      const body = readOnlyTemplateBody();
      const at = (body.ceiling as unknown[]).length;
      const created = await createTemplate({ ...body, ceiling: [...(body.ceiling as unknown[]), entry] });
      said.push(`${label}: ${created.status} ${created.text.slice(0, 200)}`);
      const stored = as.templateStore.getByApprovalEvent(body.approval_event_id as string) !== undefined;
      const [status, error, description] = await intakeAnswer(entry);
      said.push(`${label} at PAR: ${status} ${String(error)} ${String(description)}`);
      const said_ = String(description).replace(/ \(authorization details index 0\)$/, "");
      const parsed = JSON.parse(created.text.startsWith("{") ? created.text : "{}") as { error_description?: string };
      outcomes[label] = { created: [created.status, created.error, parsed.error_description], stored, intake: [status, error] };
      expected[label] = { created: [400, "invalid_authorization_details", `ceiling[${at}] ${said_}`], stored: false, intake: [400, "invalid_authorization_details"] };
    }
    expect(outcomes, said.join("\n")).toEqual(expected);
  });

  it("refuses the same entries at a template proposal, POST /templates/proposals, with the same answer, and opens no proposal", async () => {
    const outcomes: Record<string, unknown> = {};
    const expected: Record<string, unknown> = {};
    for (const [label, entry] of [
      ["no type", { resource: RESOURCE, actions: ["payments:invoice.read"] }],
      ["misspelled type", { type: "mission_resource_acess", resource: RESOURCE, actions: ["payments:invoice.read"] }],
      ["unregistered type", { type: "https://x.example/types/unregistered", resource: RESOURCE, actions: ["payments:invoice.read"] }],
    ] as const) {
      const { approver: _approver, approval_event_id: _event, issuer: _issuer, ...body } = readOnlyTemplateBody();
      const at = (body.ceiling as unknown[]).length;
      const res = await fetch(`${issuer}/templates/proposals`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
        body: JSON.stringify({ ...body, ceiling: [...(body.ceiling as unknown[]), entry] }),
      });
      const text = await res.text();
      const parsed = JSON.parse(text.startsWith("{") ? text : "{}") as { error?: string; error_description?: string; proposal_id?: string };
      const [, , description] = await intakeAnswer(entry);
      outcomes[label] = [res.status, parsed.error ?? text.slice(0, 60), parsed.error_description, parsed.proposal_id];
      expected[label] = [400, "invalid_authorization_details", `ceiling[${at}] ${String(description).replace(/ \(authorization details index 0\)$/, "")}`, undefined];
    }
    expect(outcomes).toEqual(expected);
  });

  it("control: a ceiling entry of mission_resource_access and one of a type the deployment registers are accepted", async () => {
    // The floor classifies no action of the registered type, so the ceiling is
    // write-bearing and Bob consents for Alice (D37, D1498).
    const created = await createTemplate({ ...readOnlyTemplateBody(), ...forAlice(), ceiling: [HR_ENTRY, ...(readOnlyTemplateBody().ceiling as unknown[])] });
    expect([created.status, created.error], created.text.slice(0, 200)).toEqual([201, undefined]);
  });
});
