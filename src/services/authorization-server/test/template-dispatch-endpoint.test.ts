/**
 * @spec draft-mcguinness-oauth-mission-template (#dispatch, #dispatch-refusals,
 * #lifecycle)
 *
 * Mission Template dispatch wired onto the real OAuth surface. A dispatcher
 * (ap-agent) redeems the impl-local MISSION_DISPATCH_GRANT_TYPE grant at
 * /token, authenticating with private_key_jwt + DPoP; the AS resolves the
 * Mission Template, runs dispatchFromTemplate, and returns a DPoP-bound
 * mission access token in ONE round trip. Covered here:
 *   - the /templates admin plane: create (service-token gated) + the
 *     template_id/template_version/template_hash it returns;
 *   - happy path dispatch + idempotency by dispatch_event_id;
 *   - out_of_template_ceiling (within policy, outside the template ceiling);
 *   - dispatch_prohibited_class (within both ceilings, but a prohibited action);
 *   - dispatcher_not_allowed;
 *   - the param-stripping regression (template_id/mission_intent/dispatch_event_id
 *     must survive stripGrantIrrelevantParams);
 *   - lifecycle revoke -> template_not_active on a subsequent dispatch.
 */

import { type Server } from "node:http";
import {
  aamReconciliationTemplate,
  APPROVAL_FLOOR,
  CANONICAL_RESOURCE,
  DERIVATION_POLICY,
  demoReconciliationTemplate,
  DEV_SERVICE_TOKEN,
  DISPATCH_PROHIBITED_ACTIONS,
  PROGRESSIVE_PROFILE,
} from "@mission/demo-data";
import {
  calculateJwkThumbprint,
  createRemoteJWKSet,
  decodeJwt,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { SWITCHED_RETRY_AFTER_S, switchableDpopReplay } from "./dpop-replay-switch.helper.js";
import { commitAtNextIssue, commitDuringDrain, expectFenceRefusal } from "./release-fence.helper.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import {
  buildAuthorizationServer,
  type BuiltAs,
  prohibitedPredicatesOf,
  publishedProhibitedPredicateMapping,
  registerIntentSubmissionEvidenceType,
  unregisterIntentSubmissionEvidenceType,
} from "../src/index.js";
import { FAR_EXPIRES_AT } from "./relative-expiry.helper.js";
import { actorClients } from "./actor-profiles.helper.js";

const PORT = 14477;
const ISSUER = `http://localhost:${PORT}`;
const RESOURCE = CANONICAL_RESOURCE;
const FAR_FUTURE = FAR_EXPIRES_AT;

type DpopKeys = { privateKey: CryptoKey; publicKey: CryptoKey };
/** A client this file authenticates as with private_key_jwt (its `kid` is `<id>-auth`). */
type Client = { id: string; key: CryptoKey };

/** A second permitted Dispatcher, registered only for this file (#1325). */
const SCHEDULER = "erp-scheduler";

let as: BuiltAs;
let asServer: Server;
let clientKey: CryptoKey;
let schedulerKey: CryptoKey;
let dpopKeys: DpopKeys;
let seq = 0;

const apAgent = (): Client => ({ id: "ap-agent", key: clientKey });
const scheduler = (): Client => ({ id: SCHEDULER, key: schedulerKey });

async function clientAssertion(client: Client = apAgent()): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client.id}-auth` })
    .setIssuer(client.id)
    .setSubject(client.id)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(client.key);
}

async function dpopProof(htu: string, htm: string, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu, htm, ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpopKeys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(dpopKeys.privateKey);
}

/** A DPoP proof with exactly the given claims beside htu, htm and jti: no `iat` unless `claims` sets one. */
async function rawProof(claims: Record<string, unknown>): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpopKeys.publicKey) })
    .sign(dpopKeys.privateKey);
}

/**
 * POST /token with private_key_jwt + DPoP, with the mandatory dpop-nonce retry.
 * `makeProof` replaces the default fresh proof (the freshness cases).
 */
async function tokenRequest(
  params: Record<string, string>,
  makeProof?: (extra: Record<string, unknown>) => Promise<string>,
  client?: Client,
): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const proof = makeProof ?? ((extra: Record<string, unknown>) => dpopProof(htu, "POST", extra));
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(client),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/**
 * POST /templates (service-token admin plane). `token: null` omits the header
 * entirely (the "absent" case); a default parameter cannot express that,
 * since it substitutes on an explicit `undefined` argument too.
 */
async function createTemplateAdmin(body: unknown, token: string | null = DEV_SERVICE_TOKEN): Promise<Response> {
  return fetch(`${ISSUER}/templates`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token !== null ? { "x-service-token": token } : {}),
    },
    body: JSON.stringify(body),
  });
}

async function templateLifecycle(id: string, operation: string): Promise<Response> {
  return fetch(`${ISSUER}/templates/${id}/lifecycle`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ operation }),
  });
}

/** The demo read-only reconciliation template body, with a fresh (unique)
 *  approval_event_id so each call mints a DISTINCT template_id (createTemplate
 *  is idempotent by approval_event_id, and the demo instance is already seeded
 *  under its own fixed id at server construction). */
function readOnlyTemplateBody(): Record<string, unknown> {
  return {
    ...demoReconciliationTemplate(ISSUER),
    approval_event_id: `tmpl-evt-${seq++}`,
  };
}

/** A read-only Mission Intent: invoice.read only, within both ceilings. */
// @spec mission#submission-via-par — the wire value is the Submission envelope.
function readOnlyIntent(): string {
  return JSON.stringify({
    intent: {
      goal: "reconcile Acme invoices",
      target_resources: [RESOURCE],
      expires_at: FAR_FUTURE,
    },
  });
}

async function dispatch(params: {
  templateId: string;
  intent: string;
  dispatchEventId: string;
  scope?: string;
  /** @spec mission#authority-proposal — the dispatcher's proposal on the
   *  standard authorization_details parameter of the dispatch grant. */
  authorizationDetails?: string;
  makeProof?: (extra: Record<string, unknown>) => Promise<string>;
  /** The authenticated Dispatcher; ap-agent when omitted. */
  client?: Client;
}): Promise<Response> {
  return tokenRequest(
    {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: params.templateId,
      mission_intent: params.intent,
      dispatch_event_id: params.dispatchEventId,
      ...(params.scope ? { scope: params.scope } : {}),
      ...(params.authorizationDetails ? { authorization_details: params.authorizationDetails } : {}),
    },
    params.makeProof,
    params.client,
  );
}

/** A held Dispatch Policy snapshot; `select_agent` is its Agent selection rule (@spec approval-governance#activation-policy-commitment). */
const heldPolicy = (id: string, rule: { select_agent?: string; derivation_limit_ceiling?: number | null } = {}) => ({
  version: "1",
  content_type: "application/json",
  content: JSON.stringify({ id, ...rule }),
});

/** The token endpoint's DPoP replay cache, switchable to full (#1173). */
const replay = switchableDpopReplay();

beforeAll(async () => {
  const schedulerKeys = await generateKeyPair("ES256", { extractable: true });
  schedulerKey = schedulerKeys.privateKey;
  const schedulerJwk = {
    ...(await exportJWK(schedulerKeys.publicKey)),
    kid: `${SCHEDULER}-auth`,
    alg: "ES256",
    use: "sig",
  };
  as = await buildAuthorizationServer({
    // @spec #1173 (D375): switchable to full for the cache-bound cases.
    dpopProofReplay: replay,
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    // @spec mission-template#dispatch (#1325): a second Dispatcher, so the
    // recorded activation_actor can be told apart by authenticated client.
    testClients: [
      {
        client_id: SCHEDULER,
        client_name: "ERP scheduler (a second Dispatcher)",
        grant_types: [MISSION_DISPATCH_GRANT_TYPE],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [schedulerJwk] },
        authorization_details_types: ["mission_resource_access"],
      },
      // A listed Agent a Dispatch Policy selects, registered as a client
      // issued refresh tokens: an instance's form is decided for its own
      // client (D1411).
      ...actorClients("agent-A1"),
    ],
    // @spec mission-template#the-mission-template, approval-governance#activation-policy-commitment
    // — deployment Dispatch Policies: each held snapshot (whose digest a
    // template commits) and, for multi-Agent templates, an Agent selection rule.
    dispatchPolicies: {
      "test-route-a1": heldPolicy("test-route-a1", { select_agent: "agent-A1" }),
      "test-route-unlisted": heldPolicy("test-route-unlisted", { select_agent: "governed-agent" }),
      "test-no-rule": heldPolicy("test-no-rule"),
      "wide-reconciliation": heldPolicy("wide-reconciliation"),
      // @spec mission-template#dispatch, derivation-limits#effective-limit
      // (#1119): a Dispatch Policy stating the per-instance maximum.
      "test-limit-3": heldPolicy("test-limit-3", { derivation_limit_ceiling: 3 }),
    },
  });
  asServer = as.provider.listen(PORT);
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  dpopKeys = await generateKeyPair("ES256", { extractable: true });
});

afterAll(() => {
  asServer?.close();
});

describe("Mission Template admin plane (@spec mission-template)", () => {
  it("POST /templates creates a template (service-token gated)", async () => {
    const res = await createTemplateAdmin(readOnlyTemplateBody());
    const body = (await res.json()) as { template_id?: string; template_version?: string; template_hash?: string };
    expect(res.status, JSON.stringify(body)).toBe(201);
    expect(body.template_id).toMatch(/^tmpl_/);
    expect(body.template_version).toBeTruthy();
    expect(body.template_hash).toMatch(/^sha-256:/);
  });

  it("accepts the shared AAM reconciliation template body, the terminal exhibit's payload (@spec mission-template#the-mission-template)", async () => {
    const res = await createTemplateAdmin(aamReconciliationTemplate(ISSUER, `aam-shared-${seq++}`));
    const body = (await res.json()) as { template_id?: string };
    expect(res.status, JSON.stringify(body)).toBe(201);
    expect(body.template_id).toMatch(/^tmpl_/);
  });

  // @spec resource-access#entry-validation (#1278, D457): a template ceiling
  // entry carrying `locations` is refused at consent, naming the entry, rather
  // than stored and refused only when a dispatch derives from it.
  it("refuses a template whose ceiling entry carries locations, naming the entry, and creates no template", async () => {
    for (const locations of [[], null]) {
      const body = readOnlyTemplateBody();
      const ceiling = (body.ceiling as Record<string, unknown>[]).map((e, i) => (i === 0 ? { ...e, locations } : e));
      const res = await createTemplateAdmin({ ...body, ceiling });
      const out = (await res.json()) as { error?: string; error_description?: string; template_id?: string };
      expect(res.status, JSON.stringify(out)).toBe(400);
      expect(out.error).toBe("invalid_request");
      expect(out.error_description).toBe(
        "ceiling[0] carries locations, which the mission_resource_access type does not use",
      );
      expect(out.template_id).toBeUndefined();
      expect(as.templateStore.getByApprovalEvent(body.approval_event_id as string)).toBeUndefined();
    }
  });

  // @spec mission#subset (#1399, D538): a template ceiling entry carrying an
  // unsupported member is refused at consent, naming the entry, rather than
  // stored and dropped when a dispatch derives from it.
  it("refuses a template whose ceiling entry carries an unsupported member, naming the entry, and creates no template", async () => {
    for (const invoice_ids of [["INV-7"], null]) {
      const body = readOnlyTemplateBody();
      const ceiling = (body.ceiling as Record<string, unknown>[]).map((e, i) => (i === 0 ? { ...e, invoice_ids } : e));
      const res = await createTemplateAdmin({ ...body, ceiling });
      const out = (await res.json()) as { error?: string; error_description?: string; template_id?: string };
      expect(res.status, JSON.stringify(out)).toBe(400);
      expect(out.error).toBe("invalid_request");
      expect(out.error_description).toBe(
        "ceiling[0] carries invoice_ids, which is not a supported member of the mission_resource_access type",
      );
      expect(out.template_id).toBeUndefined();
      expect(as.templateStore.getByApprovalEvent(body.approval_event_id as string)).toBeUndefined();
    }
  });

  // @spec resource-access#subset (#1377, D538, D684): a template ceiling entry
  // naming an action family is unsupported input, refused at consent, naming
  // the entry and the family, rather than stored and refused only at dispatch.
  it("refuses a template whose ceiling entry names an action family, naming the entry, and creates no template (#1377)", async () => {
    const body = readOnlyTemplateBody();
    const ceiling = (body.ceiling as Record<string, unknown>[]).map((e, i) =>
      i === 0 ? { ...e, actions: [...(e.actions as string[]), "payments:invoice.*"] } : e,
    );
    const res = await createTemplateAdmin({ ...body, ceiling });
    const out = (await res.json()) as { error?: string; error_description?: string; template_id?: string };
    expect(res.status, JSON.stringify(out)).toBe(400);
    expect(out.error).toBe("invalid_request");
    expect(out.error_description).toBe(
      "ceiling[0] carries the action family payments:invoice.*, which this authorization server does not support",
    );
    expect(out.template_id).toBeUndefined();
    expect(as.templateStore.getByApprovalEvent(body.approval_event_id as string)).toBeUndefined();
  });

  // @spec resource-access#resource-access-type (D634): a template ceiling entry
  // whose `delegation` carries a member the authorization server does not
  // implement is refused at consent, naming the entry and the member, rather
  // than stored and carried unchanged when a dispatch derives from it.
  it("refuses a template whose ceiling entry's delegation carries an unsupported member, naming it, and creates no template (D634)", async () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ max_depth: 1, future_policy: { max_uses: 1 } }, "delegation.future_policy"],
      [{ max_depth: 1, children: { max_children: 1, future_child_control: true } }, "delegation.children.future_child_control"],
    ];
    for (const [delegation, member] of cases) {
      const body = readOnlyTemplateBody();
      const ceiling = (body.ceiling as Record<string, unknown>[]).map((e, i) => (i === 0 ? { ...e, delegation } : e));
      const res = await createTemplateAdmin({ ...body, ceiling });
      const out = (await res.json()) as { error?: string; error_description?: string; template_id?: string };
      expect(res.status, JSON.stringify(out)).toBe(400);
      expect(out.error).toBe("invalid_request");
      expect(out.error_description).toBe(`ceiling[0] carries ${member}, which is not a supported delegation member`);
      expect(out.template_id).toBeUndefined();
      expect(as.templateStore.getByApprovalEvent(body.approval_event_id as string)).toBeUndefined();
    }
  });

  // @spec resource-access#matching-allowed-delegates, child-delegation#fanout
  // (#1373): a template ceiling entry whose delegate matcher carries a member
  // other than `sub` and `sub_profile`, or neither, is refused at consent,
  // naming the entry, rather than stored and refused only at dispatch.
  it("refuses a template whose ceiling entry carries a malformed delegate matcher, naming the entry, and creates no template", async () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [
        { max_depth: 1, allowed_delegates: [{ sub_profile: "ai_agent", org: "A" }] },
        "ceiling[0] delegation.allowed_delegates entries carry no member 'org'",
      ],
      [
        { max_depth: 1, children: { allowed_child_actors: [{}] } },
        "ceiling[0] delegation.children.allowed_child_actors entries must carry sub or sub_profile",
      ],
    ];
    for (const [delegation, description] of cases) {
      const body = readOnlyTemplateBody();
      const ceiling = (body.ceiling as Record<string, unknown>[]).map((e, i) => (i === 0 ? { ...e, delegation } : e));
      const res = await createTemplateAdmin({ ...body, ceiling });
      const out = (await res.json()) as { error?: string; error_description?: string; template_id?: string };
      expect(res.status, JSON.stringify(out)).toBe(400);
      expect(out.error).toBe("invalid_request");
      expect(out.error_description).toBe(description);
      expect(out.template_id).toBeUndefined();
      expect(as.templateStore.getByApprovalEvent(body.approval_event_id as string)).toBeUndefined();
    }
  });

  // @spec resource-access#entry-validation, resource-access#resource-contract
  // (D1494): an operation-based ceiling entry naming no action, its `actions`
  // absent or empty, is refused invalid_authorization_details at creation by
  // the rule proposal intake applies, whether or not a resource contract
  // covers its resource; nothing is stored, so no dispatch derives from it.
  it("refuses invalid_authorization_details a template whose ceiling entry names no action, at a resource with a resource contract and at one without, and creates no template (D1494)", async () => {
    /** The reports resource, in the template ceiling, which no contract declaration covers. */
    const REPORTS = "http://localhost:4410/api";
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
        const res = await createTemplateAdmin({ ...body, ceiling });
        const text = await res.text();
        const out = (() => {
          try {
            return JSON.parse(text) as { error?: string; error_description?: string };
          } catch {
            return { error: text.slice(0, 60) };
          }
        })();
        said.push(`${where} ${label}: ${res.status} ${text.slice(0, 200)}`);
        const stored = as.templateStore.getByApprovalEvent(body.approval_event_id as string);
        let dispatched: unknown = null;
        if (stored) {
          const d = await dispatch({
            templateId: stored.id,
            intent: JSON.stringify({
              intent: { goal: "reconcile Acme invoices against the reports", target_resources: [RESOURCE, REPORTS], expires_at: FAR_FUTURE },
            }),
            dispatchEventId: `d1494-${seq++}`,
          });
          const dtext = await d.text();
          const instance = d.status === 200
            ? as.kernel.get((decodeJwt((JSON.parse(dtext) as { access_token: string }).access_token) as { mission: { id: string } }).mission.id)
            : undefined;
          said.push(`${where} ${label} dispatch: ${d.status} ${instance ? JSON.stringify(instance.authority_set.map((e) => [e.resource, e.actions])) : dtext.slice(0, 200)}`);
          dispatched = [d.status, (() => {
            try {
              return (JSON.parse(dtext) as { error?: string }).error;
            } catch {
              return dtext.slice(0, 60);
            }
          })()];
        }
        outcomes[`${where} ${label}`] = { created: [res.status, out.error], stored: stored !== undefined, dispatched };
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

  it("rejects an absent or wrong x-service-token with 401", async () => {
    const absent = await createTemplateAdmin(readOnlyTemplateBody(), null);
    expect(absent.status).toBe(401);
    const wrong = await createTemplateAdmin(readOnlyTemplateBody(), "not-the-token");
    expect(wrong.status).toBe(401);
  });
});

describe("mission-dispatch grant at /token (@spec mission-template#dispatch)", () => {
  // @spec mission-template#dispatch, derivation-limits#effective-limit
  // (#1119, D327): each dispatched instance's derivation_limit is established
  // at its own Dispatch, never above the maximum the committed Dispatch Policy
  // states, whatever it requests; the deployment imposes no ceiling here.
  // @spec mission-template#template-consent, derivation-limits#approval-rendering
  // (#1119): the stand-in returns the disclosure a human template-consent page
  // would render, beside max_active and the dispatch rate.
  it("template consent discloses the per-instance derivation-limit rule and maximum the Dispatch Policy states, beside max_active and the dispatch rate", async () => {
    const created = await createTemplateAdmin({ ...readOnlyTemplateBody(), dispatch_policy: { id: "test-limit-3", version: "1" } });
    const body = (await created.json()) as {
      disclosure?: { max_active?: number; dispatch_rate?: { limit: number; window_s: number }; derivation_limit?: string[] };
    };
    expect(created.status).toBe(201);
    const template = readOnlyTemplateBody() as { max_active: number; rate_per_min: number };
    expect(body.disclosure?.max_active).toBe(template.max_active);
    expect(body.disclosure?.dispatch_rate).toEqual({ limit: template.rate_per_min, window_s: 60 });
    expect(body.disclosure?.derivation_limit).toEqual([
      "Each dispatched instance created under this consent establishes its own derivation limit from its own request, never above 3.",
      "This maximum is local to each dispatched instance: it is not a budget across the Missions this consent admits, their descendants, or their lifetimes.",
    ]);
    // A Dispatch Policy stating no maximum is disclosed as guaranteeing none.
    const unbounded = await createTemplateAdmin(readOnlyTemplateBody());
    const unboundedBody = (await unbounded.json()) as { disclosure?: { derivation_limit?: string[] } };
    expect(unboundedBody.disclosure?.derivation_limit?.[0]).toBe(
      "Each dispatched instance created under this consent establishes its own derivation limit from its own request; no finite maximum is guaranteed.",
    );
  });

  it("a Dispatch under a Dispatch Policy stating a per-instance maximum records it, capping a larger request, each instance counting its own", async () => {
    const created = await createTemplateAdmin({ ...readOnlyTemplateBody(), dispatch_policy: { id: "test-limit-3", version: "1" } });
    const { template_id } = (await created.json()) as { template_id: string };
    expect(created.status).toBe(201);
    const intentRequesting = (limit?: number) =>
      JSON.stringify({
        intent: {
          goal: "reconcile Acme invoices",
          target_resources: [RESOURCE],
          expires_at: FAR_FUTURE,
          ...(limit === undefined ? {} : { requested_derivation_limit: limit }),
        },
      });
    for (const [limit, recorded] of [[undefined, 3], [10, 3], [2, 2]] as const) {
      const res = await dispatch({ templateId: template_id, intent: intentRequesting(limit), dispatchEventId: `evt-limit-${seq++}` });
      const body = (await res.json()) as { mission_id?: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      const instance = as.kernel.get(body.mission_id as string);
      expect(instance?.derivation_limit, String(limit)).toBe(recorded);
      expect(instance?.derivation_count, String(limit)).toBe(1);
    }
  });

  it("a dispatched instance approved for two audiences gets a token carrying only the entries approved for its audience: the other audience's entry does not ride (@spec mission#token-response, #1503 finding 7, D733)", async () => {
    // The second audience is the reports API: the ledger's actions are
    // cross-domain, so a Dispatch never grants them (#1710, D877).
    const REPORTS = "http://localhost:4410/api";
    const payments = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } };
    const reports = { type: "mission_resource_access", resource: REPORTS, actions: ["reports:report.read"] };
    const created = await createTemplateAdmin({ ...readOnlyTemplateBody(), ceiling: [payments, reports] });
    const createdBody = (await created.json()) as { template_id?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(201);
    const res = await dispatch({
      templateId: createdBody.template_id as string,
      intent: JSON.stringify({ intent: { goal: "reconcile Acme invoices against the quarterly reports", target_resources: [RESOURCE, REPORTS], expires_at: FAR_FUTURE } }),
      dispatchEventId: `evt-audience-${seq++}`,
      authorizationDetails: JSON.stringify([payments, reports]),
    });
    const body = (await res.json()) as { access_token?: string; mission_id?: string; authorization_details?: Array<{ resource: string }> };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const instance = as.kernel.get(body.mission_id as string);
    expect(new Set(instance?.authority_set.map((e) => e.resource))).toEqual(new Set([RESOURCE, REPORTS]));
    const claims = decodeJwt(body.access_token as string);
    const carried = claims.authorization_details as Array<{ resource: string }>;
    expect(carried.length).toBeGreaterThan(0);
    expect(carried.every((e) => e.resource === claims.aud)).toBe(true);
    expect(carried.length).toBeLessThan(instance?.authority_set.length ?? 0);
    expect(body.authorization_details?.map((e) => e.resource)).toEqual(carried.map((e) => e.resource));
  });

  it("happy path: dispatch mints a DPoP-bound mission token, and a repeated dispatch_event_id is idempotent", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };

    const res = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: "evt-happy" });
    const body = (await res.json()) as {
      access_token?: string;
      token_type?: string;
      expires_in?: number;
      mission_id?: string;
      mission_expires_at?: string;
      authorization_details?: unknown;
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.token_type).toBe("DPoP");
    expect(body.mission_id).toBeTruthy();
    expect(res.headers.get("cache-control")).toContain("no-store");

    // The token is a real, resource-bound JWT (verifies on the AS jwks_uri).
    const jwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
    const { payload } = await jwtVerify(body.access_token as string, jwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    // cnf.jkt is the DISPATCHER's own DPoP key.
    const dispatcherJkt = await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey));
    expect((payload.cnf as { jkt?: string } | undefined)?.jkt).toBe(dispatcherJkt);
    // The load-bearing mission-binding claim: extraTokenClaims attaches it via
    // grantId -> findByGrant -> gateDerivation. This exercises the novel bit of
    // the dispatch flow (the Grant is owned by the dispatcher while the record's
    // client_id is the recipient), and confirms it still resolves to the instance.
    const missionClaim = payload.mission as { id?: string } | undefined;
    expect(missionClaim?.id).toBe(body.mission_id);

    // @spec mission#delegation (delegate model, P0-2) — the dispatcher is the
    // party actually redeeming this token (the immediate client), so the
    // token's top-level client_id names it, NOT the template's recipient
    // (record.client_id, asserted separately below).
    expect(payload.client_id).toBe("ap-agent");

    const record = as.kernel.get(body.mission_id as string);
    expect(record).toBeDefined();
    // @spec mission#grant-binding (issue #647) — the dispatch body carries the
    // instance's COMMITTED effective expiry verbatim off the record.
    expect(body.mission_expires_at).toBe(record?.expires_at);
    // @spec mission-template#dispatch — the template's per_instance_lifetime_s
    // (900s) is the narrowest bound here, and the addend is measured from the
    // instance's OWN committed created_at: created_at + 900s EXACTLY, not from a
    // second clock read taken elsewhere in the dispatch.
    expect(Date.parse(record!.expires_at) - Date.parse(record!.created_at)).toBe(900_000);
    expect(Date.parse(record!.expires_at)).toBeLessThan(Date.parse(FAR_FUTURE));
    expect(body.authorization_details).toEqual(as.kernel.effectiveAuthoritySet(record!));
    const actions = (body.authorization_details as Array<{ actions: string[] }>).flatMap((e) => e.actions);
    for (const a of actions) {
      expect(a.endsWith(".read") || a.endsWith(".list")).toBe(true);
    }
    expect(record?.approval_basis.consent_principal.sub).toBe("bob");
    expect(record?.client_id).toBe("subagent-invoice-extractor");
    expect(record?.template?.template_hash).toMatch(/^sha-256:/);

    // A SECOND dispatch with the SAME dispatch_event_id is idempotent: same mission_id.
    const second = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: "evt-happy" });
    const secondBody = (await second.json()) as { mission_id?: string; mission_expires_at?: string };
    expect(second.status, JSON.stringify(secondBody)).toBe(200);
    expect(secondBody.mission_id).toBe(body.mission_id);
    // @spec mission#grant-binding — a creation replay returns the COMMITTED
    // value unchanged: the same string, never re-derived from the replay's own
    // (later) clock.
    expect(secondBody.mission_expires_at).toBe(body.mission_expires_at);
  });

  it("a dispatched instance ending inside the token lifetime gets an access token that expires no later than it (@spec mission#mission-bound-tokens)", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    const intent = JSON.stringify({
      intent: {
        goal: "reconcile Acme invoices",
        target_resources: [RESOURCE],
        expires_at: new Date(Date.now() + 60_000).toISOString(), // inside the 300 s lifetime
      },
    });
    const res = await dispatch({ templateId: template_id, intent, dispatchEventId: "evt-exp-clamp" });
    const body = (await res.json()) as { access_token?: string; mission_id?: string; expires_in?: number };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const missionExp = Math.floor(Date.parse(as.kernel.get(body.mission_id as string)?.expires_at as string) / 1000);
    const at = decodeJwt(body.access_token as string) as { iat: number; exp: number };
    expect(at.exp).toBeLessThanOrEqual(missionExp);
    expect(at.exp - at.iat).toBeLessThan(300);
  });

  it("param-stripping regression: template_id/mission_intent/dispatch_event_id survive to the handler", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    const res = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: "evt-stripping" });
    const body = (await res.json()) as { error?: string; error_description?: string; mission_id?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.error).toBeUndefined();
    expect(body.mission_id).toBeTruthy();
  });

  it("out_of_template_ceiling: within POLICY but outside the (read-only) TEMPLATE ceiling", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    // payments:payment.schedule is within the derivation policy ceiling (so the
    // FIRST derivation succeeds) but is dropped from the read-only template's
    // ceiling (only .read/.list actions survive there).
    const intent = JSON.stringify({
      intent: {
        goal: "schedule a payment",
        target_resources: [RESOURCE],
        expires_at: FAR_FUTURE,
      },
    });
    const res = await dispatch({
      templateId: template_id,
      intent,
      dispatchEventId: "evt-ceiling",
      authorizationDetails: JSON.stringify([
        { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:payment.schedule"] },
      ]),
    });
    const body = (await res.json()) as { mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.mission_denial_reason).toBe("out_of_template_ceiling");
  });

  it("dispatch_prohibited_class: within both ceilings, but a dispatch-prohibited action", async () => {
    // A template whose ceiling equals the full derivation-policy ceiling
    // (includes payments:payment.execute, which DISPATCH_PROHIBITED_ACTIONS bars).
    const created = await createTemplateAdmin({
      template_version: "tmpl-wide-1",
      issuer: ISSUER,
      approver: { iss: ISSUER, sub: "bob" },
      ceiling: DERIVATION_POLICY.ceiling,
      dispatch_policy: { id: "wide-reconciliation", version: "1" },
      dispatchers: ["ap-agent"],
      recipients: { subjects: [{ iss: ISSUER, sub: "bob" }], agents: ["subagent-invoice-extractor"] },
      per_instance_lifetime_s: 900,
      max_active: 5,
      rate_per_min: 30,
      review_cadence_s: 86400,
      approval_event_id: `tmpl-evt-wide-${seq++}`,
      expires_at: FAR_FUTURE,
    });
    const { template_id } = (await created.json()) as { template_id: string };
    expect(DISPATCH_PROHIBITED_ACTIONS).toContain("payments:payment.execute");

    const intent = JSON.stringify({
      intent: {
        goal: "execute a payment",
        target_resources: [RESOURCE],
        expires_at: FAR_FUTURE,
      },
    });
    const res = await dispatch({ templateId: template_id, intent, dispatchEventId: "evt-prohibited" });
    const body = (await res.json()) as { mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.mission_denial_reason).toBe("dispatch_prohibited_class");
  });

  it("dispatcher_not_allowed: ap-agent is not on the template's dispatchers list", async () => {
    const created = await createTemplateAdmin({
      ...readOnlyTemplateBody(),
      dispatchers: ["not-ap-agent"],
    });
    const { template_id } = (await created.json()) as { template_id: string };
    const missionsBefore = as.kernel.allMissions().length;
    const res = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: "evt-dispatcher" });
    const body = (await res.json()) as { mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(403);
    expect(body.mission_denial_reason).toBe("dispatcher_not_allowed");
    // A refused Dispatch commits nothing: no Mission and no dispatch event.
    expect(as.kernel.allMissions().length).toBe(missionsBefore);
    expect(as.templateStore.dispatchesSince(template_id, "1970-01-01T00:00:00.000Z")).toBe(0);
  });

  it("recipient_not_allowed: the established Subject (the template's approver) is not in recipients.subjects (@spec mission-template#the-mission-template)", async () => {
    const created = await createTemplateAdmin({
      ...readOnlyTemplateBody(),
      recipients: { subjects: [{ iss: ISSUER, sub: "carol" }], agents: ["subagent-invoice-extractor"] },
    });
    const { template_id } = (await created.json()) as { template_id: string };
    const missionsBefore = as.kernel.allMissions().length;
    const res = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: "evt-subject" });
    const body = (await res.json()) as { mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(403);
    expect(body.mission_denial_reason).toBe("recipient_not_allowed");
    // A refused Dispatch commits nothing: no Mission and no dispatch event.
    expect(as.kernel.allMissions().length).toBe(missionsBefore);
    expect(as.templateStore.dispatchesSince(template_id, "1970-01-01T00:00:00.000Z")).toBe(0);
  });

  // @spec mission-template#the-mission-template — the Mission Issuer selects
  // the Agent; the request names none, and a parameter that tries is ignored.
  it("the Agent is never taken from the request: a Dispatch naming an Agent commits the template's Agent", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    const res = await tokenRequest({
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id,
      mission_intent: readOnlyIntent(),
      dispatch_event_id: `evt-agent-param-${seq++}`,
      recipient: "agent-A1",
      agent: "agent-A1",
    });
    const body = (await res.json()) as { mission_id?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(as.kernel.get(body.mission_id as string)?.client_id).toBe("subagent-invoice-extractor");
  });

  // @spec mission-template#the-mission-template, mission-template#grant-type —
  // with several listed Agents the Dispatch Policy selects one; the selection
  // is committed and kept on retry, and the token stays the Dispatcher's.
  it("with several listed Agents, the Dispatch Policy selects the Agent, a retry keeps it, and the token is bound to the Dispatcher", async () => {
    const created = await createTemplateAdmin({
      ...readOnlyTemplateBody(),
      dispatch_policy: { id: "test-route-a1", version: "1" },
      recipients: { subjects: [{ iss: ISSUER, sub: "bob" }], agents: ["subagent-invoice-extractor", "agent-A1"] },
    });
    const createdBody = (await created.json()) as { template_id: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(201);
    const eventId = `evt-agent-policy-${seq++}`;
    const res = await dispatch({ templateId: createdBody.template_id, intent: readOnlyIntent(), dispatchEventId: eventId });
    const body = (await res.json()) as { mission_id?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(as.kernel.get(body.mission_id as string)?.client_id).toBe("agent-A1");
    const { payload } = await jwtVerify(body.access_token as string, createRemoteJWKSet(new URL(`${ISSUER}/jwks`)), { issuer: ISSUER, audience: RESOURCE });
    expect(payload.client_id).toBe("ap-agent");
    expect((payload.cnf as { jkt?: string } | undefined)?.jkt).toBe(await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey)));

    const retry = await dispatch({ templateId: createdBody.template_id, intent: readOnlyIntent(), dispatchEventId: eventId });
    const retryBody = (await retry.json()) as { mission_id?: string };
    expect(retry.status, JSON.stringify(retryBody)).toBe(200);
    expect(retryBody.mission_id).toBe(body.mission_id);
    expect(as.kernel.get(retryBody.mission_id as string)?.client_id).toBe("agent-A1");
  });

  it("agent_not_selected: several listed Agents and no Dispatch Policy rule refuses the Dispatch with access_denied", async () => {
    // @spec approval-governance#activation-policy-commitment — template consent naming a policy
    // the issuer does not hold is refused: it cannot commit unheld content.
    const unheld = await createTemplateAdmin({
      ...readOnlyTemplateBody(),
      dispatch_policy: { id: "no-such-policy", version: "1" },
    });
    const unheldBody = (await unheld.json()) as { error?: string };
    expect(unheld.status, JSON.stringify(unheldBody)).toBe(400);
    expect(unheldBody.error).toBe("invalid_request");
    const created = await createTemplateAdmin({
      ...readOnlyTemplateBody(),
      dispatch_policy: { id: "test-no-rule", version: "1" },
      recipients: { subjects: [{ iss: ISSUER, sub: "bob" }], agents: ["subagent-invoice-extractor", "agent-A1"] },
    });
    const { template_id } = (await created.json()) as { template_id: string };
    const res = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: `evt-agent-none-${seq++}` });
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(403);
    expect(body.error).toBe("access_denied");
    expect(body.mission_denial_reason).toBe("agent_not_selected");
    expect(body.access_token).toBeUndefined();
  });

  it("recipient_not_allowed: a Dispatch Policy that selects an unlisted Agent is refused", async () => {
    const created = await createTemplateAdmin({
      ...readOnlyTemplateBody(),
      dispatch_policy: { id: "test-route-unlisted", version: "1" },
      recipients: { subjects: [{ iss: ISSUER, sub: "bob" }], agents: ["subagent-invoice-extractor", "agent-A1"] },
    });
    const { template_id } = (await created.json()) as { template_id: string };
    const before = as.kernel.allMissions().length;
    const res = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: `evt-agent-unlisted-${seq++}` });
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(403);
    expect(body.mission_denial_reason).toBe("recipient_not_allowed");
    expect(as.kernel.allMissions().length).toBe(before);
  });

  it("lifecycle revoke: a revoked template refuses a subsequent dispatch with template_not_active", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };

    const revoke = await templateLifecycle(template_id, "revoke");
    const revokeBody = (await revoke.json()) as { template_id?: string; state?: string };
    expect(revoke.status, JSON.stringify(revokeBody)).toBe(200);
    expect(revokeBody.state).toBe("revoked");

    const res = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: "evt-revoked" });
    const body = (await res.json()) as { mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(403);
    expect(body.mission_denial_reason).toBe("template_not_active");
  });

  // @spec mission-template#template-consent — a template whose most recent
  // human approval is older than its review_cadence dispatches nothing until a
  // fresh approval re-consents. The refusal reason is implementation-local
  // (D205) and rides access_denied, as template_not_active does.
  it("review_overdue: a template dispatches inside its review_cadence and is refused with access_denied once the approval is older", async () => {
    const created = await createTemplateAdmin({ ...readOnlyTemplateBody(), review_cadence_s: 2 });
    const createdBody = (await created.json()) as { template_id: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(201);
    const fresh = await dispatch({ templateId: createdBody.template_id, intent: readOnlyIntent(), dispatchEventId: `evt-review-${seq++}` });
    expect(fresh.status, await fresh.clone().text()).toBe(200);

    await new Promise((resolve) => setTimeout(resolve, 2200));
    const res = await dispatch({ templateId: createdBody.template_id, intent: readOnlyIntent(), dispatchEventId: `evt-review-${seq++}` });
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(403);
    expect(body.error).toBe("access_denied");
    expect(body.mission_denial_reason).toBe("review_overdue");
    expect(body.access_token).toBeUndefined();
  }, 15_000);
});

describe("a Dispatch never grants a prohibited class, one witness per predicate (@spec mission-template#prohibited-classes, #1710, D877)", () => {
  const LEDGER = "http://localhost:4406/mcp";
  const EPOCH = "1970-01-01T00:00:00.000Z";
  /** The published mapping, read from configuration alone (no resource-to-AS map). */
  const published = publishedProhibitedPredicateMapping(APPROVAL_FLOOR, PROGRESSIVE_PROFILE.external_communication_actions);

  /** A template whose ceiling is the whole derivation-policy ceiling, so each prohibited action is within both ceilings. */
  async function wideTemplate(): Promise<string> {
    const created = await createTemplateAdmin({
      template_version: "tmpl-wide-predicates-1",
      issuer: ISSUER,
      approver: { iss: ISSUER, sub: "bob" },
      ceiling: DERIVATION_POLICY.ceiling,
      dispatch_policy: { id: "wide-reconciliation", version: "1" },
      dispatchers: ["ap-agent"],
      recipients: { subjects: [{ iss: ISSUER, sub: "bob" }], agents: ["subagent-invoice-extractor"] },
      per_instance_lifetime_s: 900,
      max_active: 5,
      rate_per_min: 30,
      review_cadence_s: 86400,
      approval_event_id: `tmpl-evt-wide-predicates-${seq++}`,
      expires_at: FAR_FUTURE,
    });
    const body = (await created.json()) as { template_id: string };
    expect(created.status, JSON.stringify(body)).toBe(201);
    return body.template_id;
  }

  // Privileged administration has no shipped action; its witness is at the
  // kernel (template.test.ts), under a classification that makes one.
  it.each([
    ["irreversible_action", RESOURCE, "payments:payment.execute"],
    ["external_commitment", RESOURCE, "payments:remittance.send"],
    ["external_communication", RESOURCE, "payments:vendor.read"],
    ["cross_domain", LEDGER, "ledger:vendor.read"],
    ["cross_domain", LEDGER, "ledger:journal.write"],
  ] as const)(
    "refuses dispatch_prohibited_class, committing nothing, a Dispatch whose only action the published mapping classifies %s (%s %s), within both ceilings",
    async (predicate, resource, action) => {
      const entry = { type: "mission_resource_access" as const, resource, actions: [action] };
      expect(prohibitedPredicatesOf(published, entry, action)).toEqual([predicate]);
      expect(DISPATCH_PROHIBITED_ACTIONS).toContain(action);
      const templateId = await wideTemplate();
      const missionsBefore = as.kernel.allMissions().length;
      const dispatchEventId = `evt-predicate-${seq++}`;
      const res = await dispatch({
        templateId,
        intent: JSON.stringify({ intent: { goal: `dispatch ${action}`, target_resources: [resource], expires_at: FAR_FUTURE } }),
        dispatchEventId,
        authorizationDetails: JSON.stringify([entry]),
      });
      const body = (await res.json()) as { mission_denial_reason?: string; access_token?: string; mission_id?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.mission_denial_reason).toBe("dispatch_prohibited_class");
      expect(body.access_token).toBeUndefined();
      expect(body.mission_id).toBeUndefined();
      // Nothing committed: no Mission, no dispatch event, and no reservation
      // of the event id, which the same Dispatcher then reuses for a Dispatch
      // the set admits.
      expect(as.kernel.allMissions().length).toBe(missionsBefore);
      expect(as.templateStore.dispatchesSince(templateId, EPOCH)).toBe(0);
      const read = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] };
      const retry = await dispatch({ templateId, intent: readOnlyIntent(), dispatchEventId, authorizationDetails: JSON.stringify([read]) });
      const retryBody = (await retry.json()) as { authorization_details?: Array<{ actions: string[] }> };
      expect(retry.status, JSON.stringify(retryBody)).toBe(200);
      expect(retryBody.authorization_details?.flatMap((e) => e.actions)).toEqual(["payments:invoice.read"]);
      expect(as.kernel.allMissions().length).toBe(missionsBefore + 1);
    },
  );
});

describe("activation_actor is the authenticated Dispatcher (@spec mission-template#dispatch, #1325)", () => {
  it("records each instance's activation_actor as the Mission Issuer and the client_id its Dispatch authenticated, for two permitted Dispatchers, never the consenting human", async () => {
    const created = await createTemplateAdmin({ ...readOnlyTemplateBody(), dispatchers: ["ap-agent", SCHEDULER] });
    const createdBody = (await created.json()) as { template_id?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(201);
    for (const client of [apAgent(), scheduler()]) {
      const res = await dispatch({
        templateId: createdBody.template_id as string,
        intent: readOnlyIntent(),
        dispatchEventId: `evt-actor-${client.id}`,
        client,
      });
      const body = (await res.json()) as { mission_id?: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      const basis = as.kernel.get(body.mission_id as string)?.approval_basis;
      expect(basis?.activation_actor).toEqual({ iss: ISSUER, sub: client.id });
      expect(basis?.activation_actor).not.toEqual(basis?.consent_principal);
    }
  });
});

describe("Dispatch idempotency at /token (@spec mission-template#dispatch, mission#intent-submission-evidence)", () => {
  // A test evidence type whose stage-2 verifier can be flipped to FAIL,
  // simulating an artifact that lapsed AFTER the first Dispatch completed.
  // Registered by this block only; the shipped registry is empty.
  const STUB_TYPE = "urn:test:intent-evidence:dispatch-stub";
  let failVerification = false;
  beforeAll(() => {
    registerIntentSubmissionEvidenceType(STUB_TYPE, {
      validate(entry) {
        if (typeof entry.assertion !== "string") throw new Error("assertion required");
      },
      async verify() {
        if (failVerification) throw new Error("artifact expired after completion");
        return { admitted: true };
      },
    });
  });
  afterAll(() => unregisterIntentSubmissionEvidenceType(STUB_TYPE));

  /** The read-only Intent's Submission envelope, with optional evidence. */
  const envelope = (goal: string, assertion?: string): string =>
    JSON.stringify({
      intent: { goal, target_resources: [RESOURCE], expires_at: FAR_FUTURE },
      ...(assertion ? { evidence: [{ type: STUB_TYPE, assertion }] } : {}),
    });
  const newTemplate = async (): Promise<string> => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    return ((await created.json()) as { template_id: string }).template_id;
  };

  it("binds Dispatch recovery to the requested scope including omission", async () => {
    const input = { templateId: await newTemplate(), intent: readOnlyIntent(), dispatchEventId: "evt-scope" };
    const first = await dispatch(input);
    const delivered = await first.json() as { mission_id: string; mission_intent_hash: string; mission_subject: { iss: string; sub: string } };
    expect(delivered.mission_intent_hash).toMatch(/^sha-256:/);
    expect(delivered.mission_subject).toMatchObject({ iss: ISSUER, sub: expect.any(String) });
    expect(first.status, JSON.stringify(delivered)).toBe(200);
    const retry = await dispatch({ ...input, scope: "invoice.read" });
    expect(retry.status).toBe(400);
    expect(await retry.json()).toMatchObject({ error: "invalid_request" });
    expect(await (await dispatch(input)).json()).toMatchObject({
      mission_id: delivered.mission_id,
      mission_intent_hash: delivered.mission_intent_hash,
      mission_subject: delivered.mission_subject,
    });
  });

  it("a completed Dispatch recovers before evidence re-verification; a new Dispatch still verifies", async () => {
    failVerification = false;
    const templateId = await newTemplate();
    const first = await dispatch({ templateId, intent: envelope("reconcile Acme invoices", "a-1"), dispatchEventId: "evt-evidence" });
    const fb = (await first.json()) as { mission_id?: string };
    expect(first.status, JSON.stringify(fb)).toBe(200);

    // The artifact lapses: stage-2 verification would now fail...
    failVerification = true;
    // ...but the identical retry of the completed Dispatch recovers it.
    const retry = await dispatch({ templateId, intent: envelope("reconcile Acme invoices", "a-1"), dispatchEventId: "evt-evidence" });
    const rb = (await retry.json()) as { mission_id?: string; error?: string };
    expect(retry.status, JSON.stringify(rb)).toBe(200);
    expect(rb.mission_id).toBe(fb.mission_id);

    // A new Dispatch is not a recovery: verification runs and refuses.
    const fresh = await dispatch({ templateId, intent: envelope("reconcile Acme invoices", "a-1"), dispatchEventId: "evt-evidence-new" });
    const nb = (await fresh.json()) as { error?: string; error_description?: string };
    expect(fresh.status, JSON.stringify(nb)).toBe(400);
    expect(nb.error).toBe("invalid_mission_intent_evidence");
    failVerification = false;
  });

  it("a reused dispatch_event_id with a different intent or evidence is invalid_request, with no mission_denial_reason", async () => {
    failVerification = false;
    const templateId = await newTemplate();
    const first = await dispatch({ templateId, intent: envelope("reconcile Acme invoices", "b-1"), dispatchEventId: "evt-mismatch" });
    expect(first.status).toBe(200);
    const firstBody = (await first.json()) as { mission_id?: string };

    for (const changed of [envelope("reconcile Globex invoices", "b-1"), envelope("reconcile Acme invoices", "b-2")]) {
      const res = await dispatch({ templateId, intent: changed, dispatchEventId: "evt-mismatch" });
      const body = (await res.json()) as { error?: string; error_description?: string; mission_denial_reason?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toContain("dispatch_event_id");
      expect(body.mission_denial_reason).toBeUndefined();
    }

    // The unchanged retry still recovers the committed instance.
    const retry = await dispatch({ templateId, intent: envelope("reconcile Acme invoices", "b-1"), dispatchEventId: "evt-mismatch" });
    expect(((await retry.json()) as { mission_id?: string }).mission_id).toBe(firstBody.mission_id);
  });
});

describe("Submission Evidence at dispatch sees the exchange's presenter (@spec submission-evidence#presenter-binding, mission#intent-submission-evidence, #1988)", () => {
  // A test evidence type that agrees only with the presenter the exchange
  // established: the dispatcher's client and the DPoP key the exchange's
  // proof carried, named by the entry's assertion. Registered by this block
  // only; the shipped registry is empty.
  const CNF_TYPE = "urn:test:intent-evidence:dispatch-cnf";
  beforeAll(() => {
    registerIntentSubmissionEvidenceType(CNF_TYPE, {
      validate(entry) {
        if (typeof entry.assertion !== "string") throw new Error("assertion required");
      },
      async verify({ entry, presenter }) {
        if (presenter.cnf?.jkt !== entry.assertion) throw new Error("presenter.cnf does not name the key the exchange established");
        return { presenter_client: presenter.clientId, presenter_jkt: presenter.cnf.jkt };
      },
    });
  });
  afterAll(() => unregisterIntentSubmissionEvidenceType(CNF_TYPE));

  const envelope = (goal: string, assertion: string): string =>
    JSON.stringify({
      intent: { goal, target_resources: [RESOURCE], expires_at: FAR_FUTURE },
      evidence: [{ type: CNF_TYPE, assertion }],
    });

  it("verifies the entry with the DPoP key the dispatch exchange established, and refuses an entry naming another key invalid_mission_intent_evidence", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    const dispatcherJkt = await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey));

    const ok = await dispatch({ templateId: template_id, intent: envelope("reconcile Acme invoices", dispatcherJkt), dispatchEventId: `evt-cnf-${crypto.randomUUID()}` });
    const okBody = (await ok.json()) as { mission_id?: string };
    expect(ok.status, JSON.stringify(okBody)).toBe(200);
    const facts = as.kernel.get(okBody.mission_id as string)?.submission_evidence?.[0]?.facts;
    expect(facts).toEqual({ presenter_client: "ap-agent", presenter_jkt: dispatcherJkt });

    const other = await calculateJwkThumbprint(await exportJWK((await generateKeyPair("ES256", { extractable: true })).publicKey));
    const refused = await dispatch({ templateId: template_id, intent: envelope("reconcile Acme invoices", other), dispatchEventId: `evt-cnf-${crypto.randomUUID()}` });
    const refusedBody = (await refused.json()) as { error?: string; mission_id?: string };
    expect(refused.status, JSON.stringify(refusedBody)).toBe(400);
    expect(refusedBody.error).toBe("invalid_mission_intent_evidence");
    expect(refusedBody.mission_id).toBeUndefined();
  });
});

describe("DPoP proof freshness on the dispatch grant (@spec RFC 9449 Section 4.3, #1173)", () => {
  const nowS = (): number => Math.floor(Date.now() / 1000);
  const outside = () => [
    { label: "no iat", claims: {}, description: "DPoP proof has no iat" },
    { label: "a non-numeric iat", claims: { iat: "now" }, description: "invalid DPoP proof" },
    { label: "a boolean iat", claims: { iat: true }, description: "invalid DPoP proof" },
    { label: "a day old", claims: { iat: nowS() - 86_400 }, description: "outside the acceptance window" },
    { label: "past the window", claims: { iat: nowS() - 260 }, description: "outside the acceptance window" },
    { label: "an hour ahead", claims: { iat: nowS() + 3_600 }, description: "outside the acceptance window" },
  ];

  it("refuses a proof with no iat, a non-numeric iat, or an iat outside the acceptance window; one inside the window is accepted once and its replay refused", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    for (const { label, claims, description } of outside()) {
      const res = await dispatch({
        templateId: template_id,
        intent: readOnlyIntent(),
        dispatchEventId: `evt-stale-${crypto.randomUUID()}`,
        makeProof: (extra) => rawProof({ ...claims, ...extra }),
      });
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_dpop_proof");
      expect(body.error_description, label).toContain(description);
      expect(body.access_token, label).toBeUndefined();
    }
    for (const offset of [-230, 50]) {
      let sent = "";
      const params = { templateId: template_id, intent: readOnlyIntent(), dispatchEventId: `evt-fresh-${crypto.randomUUID()}` };
      const ok = await dispatch({ ...params, makeProof: async (extra) => (sent = await rawProof({ iat: nowS() + offset, ...extra })) });
      expect(ok.status, `iat ${offset}: ${JSON.stringify(await ok.clone().json())}`).toBe(200);
      const replay = await dispatch({ ...params, makeProof: async () => sent });
      const replayBody = (await replay.json()) as { error?: string; error_description?: string };
      expect(replay.status, `iat ${offset}, replayed`).toBe(400);
      expect(replayBody.error, `iat ${offset}, replayed`).toBe("invalid_dpop_proof");
      expect(replayBody.error_description, `iat ${offset}, replayed`).toContain("replayed");
    }
  });
});

describe("the dispatch grant at the DPoP replay cache's bound (@spec RFC 9449 Section 11.1, #1173, D375)", () => {
  it("refuses a new proof temporarily_unavailable with Retry-After, keeps a seen proof a replay, and dispatches again once capacity frees", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    const params = () => ({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: `evt-cap-${crypto.randomUUID()}` });
    let accepted = "";
    const ok = await dispatch({
      ...params(),
      makeProof: async (extra) => {
        accepted = await dpopProof(`${ISSUER}/token`, "POST", extra);
        return accepted;
      },
    });
    expect(ok.status).toBe(200);
    replay.full = true;
    try {
      const label = "a new proof";
      const res = await dispatch(params());
      const body = (await res.json()) as { error?: string; access_token?: string };
      expect(res.status, `${label}: ${JSON.stringify(body)}`).toBe(503);
      expect(body.error, label).toBe("temporarily_unavailable");
      expect(res.headers.get("retry-after"), label).toBe(String(SWITCHED_RETRY_AFTER_S));
      expect(body.access_token, label).toBeUndefined();
      const replayed = await dispatch({ ...params(), makeProof: async () => accepted });
      const replayedBody = (await replayed.json()) as { error?: string; error_description?: string };
      expect(replayed.status, "a seen proof").toBe(400);
      expect(replayedBody.error, "a seen proof").toBe("invalid_dpop_proof");
      expect(replayedBody.error_description, "a seen proof").toContain("replayed");
    } finally {
      replay.full = false;
    }
    expect((await dispatch(params())).status).toBe(200);
  });
});

describe("the release fence on the Mission dispatch grant (@spec mission#issuance-gating, #250)", () => {
  it("Mission dispatch grant: a revocation committed after the save-time gate and the signature is refused invalid_grant with mission_error revoked and no token member", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    // The new instance's token is saved through the provider, so the commit lands on it.
    const committed = commitAtNextIssue(as, "revoke");
    let res: { status: number; body: Record<string, unknown> };
    try {
      const sent = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: `evt-fence-${seq++}` });
      res = { status: sent.status, body: (await sent.json()) as Record<string, unknown> };
    } finally {
      committed.disarm();
    }
    // The commit fired inside the token's save, so the save-time gate had passed.
    const missionId = committed.missionId() as string;
    expect(missionId).toBeDefined();
    expect(as.kernel.get(missionId)?.template).toBeDefined();
    expect(as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal(res, "invalid_grant");
  });

  it("a recovered delivery: a Dispatch retry whose instance is revoked while the retry's request-path drain runs is refused invalid_grant with mission_error revoked and no token member", async () => {
    const created = await createTemplateAdmin(readOnlyTemplateBody());
    const { template_id } = (await created.json()) as { template_id: string };
    const evt = `evt-fence-replay-${seq++}`;
    const first = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: evt });
    const firstBody = (await first.json()) as { mission_id?: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    const id = firstBody.mission_id as string;
    // The retry recovers the stored token without a save, so the commit lands in the drain.
    const committed = commitDuringDrain(as, "revoke", () => id);
    let res: { status: number; body: Record<string, unknown> };
    try {
      const sent = await dispatch({ templateId: template_id, intent: readOnlyIntent(), dispatchEventId: evt });
      res = { status: sent.status, body: (await sent.json()) as Record<string, unknown> };
    } finally {
      committed.disarm();
    }
    expect(committed.missionId()).toBe(id);
    expect(as.kernel.get(id)?.termination?.reason).toBe("revoked");
    expect(as.kernel.get(id)?.derivation_count).toBe(1);
    expectFenceRefusal(res, "invalid_grant");
  });
});

describe("a Dispatch retry recovers its delivery (@spec mission-template#grant-type, expansion#creation-recovery, #250)", () => {
  type TokenBody = {
    access_token?: string;
    token_type?: string;
    expires_in?: number;
    scope?: string;
    mission_id?: string;
    mission_expires_at?: string;
    authorization_details?: Array<{ resource: string; actions: string[] }>;
    error?: string;
    mission_error?: string; mission_refusal?: string;
  };
  const send = async (templateId: string, dispatchEventId: string): Promise<{ status: number; body: TokenBody; cacheControl: string | null }> => {
    const res = await dispatch({ templateId, intent: readOnlyIntent(), dispatchEventId });
    return { status: res.status, body: (await res.json()) as TokenBody, cacheControl: res.headers.get("cache-control") };
  };
  const newTemplate = async (): Promise<string> =>
    ((await (await createTemplateAdmin(readOnlyTemplateBody())).json()) as { template_id: string }).template_id;
  /** The access tokens the provider saves while `fn` runs. */
  const issuedDuring = async <T>(fn: () => Promise<T>): Promise<[T, number]> => {
    let issued = 0;
    const listener = (): void => {
      issued++;
    };
    as.provider.on("access_token.issued", listener);
    try {
      return [await fn(), issued];
    } finally {
      as.provider.removeListener("access_token.issued", listener);
    }
  };
  /** A first Dispatch under a fresh template and event id, delivered and counted once. */
  const dispatched = async (): Promise<{ templateId: string; evt: string; id: string; first: TokenBody }> => {
    const templateId = await newTemplate();
    const evt = `evt-recover-${seq++}`;
    const first = await send(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const id = first.body.mission_id as string;
    expect(as.kernel.get(id)?.derivation_count).toBe(1);
    return { templateId, evt, id, first: first.body };
  };

  it("a lost-response retry while the delivered token is valid returns that same token, saving no token and counting nothing", async () => {
    const { templateId, evt, id, first } = await dispatched();
    const missions = as.kernel.allMissions().length;

    const [retry, issued] = await issuedDuring(() => send(templateId, evt));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.access_token).toBe(first.access_token);
    expect(issued).toBe(0);
    expect(as.kernel.get(id)?.derivation_count).toBe(1);
    expect(as.kernel.allMissions().length).toBe(missions);
    expect(retry.body.token_type).toBe("DPoP");
    expect(retry.cacheControl).toContain("no-store");
    expect(retry.body.mission_id).toBe(id);
    expect(retry.body.mission_expires_at).toBe(first.mission_expires_at);
    expect(retry.body.authorization_details).toEqual(first.authorization_details);
    expect(retry.body.scope).toBe(first.scope);
    expect(retry.body.expires_in).toBeGreaterThan(0);
    expect(retry.body.expires_in).toBeLessThanOrEqual(first.expires_in as number);
  });

  it("a retry after the delivered token expired mints a fresh token for the same instance, counted once as a delivery and never as a second Dispatch; a further retry recovers the fresh token", async () => {
    const { templateId, evt, id, first } = await dispatched();
    const recorded = as.creationIdempotency.find("ap-agent", evt);
    expect(recorded?.delivery?.access_token).toBe(first.access_token);
    // The delivered token lapses.
    as.creationIdempotency.recordDelivery("ap-agent", evt, { ...recorded?.delivery, exp: Math.floor(Date.now() / 1000) - 1 });
    const missions = as.kernel.allMissions().length;

    const [retry, issued] = await issuedDuring(() => send(templateId, evt));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.mission_id).toBe(id);
    expect(retry.body.access_token).toBeTruthy();
    expect(retry.body.access_token).not.toBe(first.access_token);
    expect(issued).toBe(1);
    expect(as.kernel.get(id)?.derivation_count).toBe(2);
    expect(as.kernel.allMissions().length).toBe(missions);

    const again = await send(templateId, evt);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(again.body.access_token).toBe(retry.body.access_token);
    expect(as.kernel.get(id)?.derivation_count).toBe(2);
  });

  it.each([
    ["suspended", "suspend", "suspended"],
    ["revoked", "revoke", "revoked"],
  ] as const)("a retry against an instance %s after its Dispatch is refused by the instance's own gate: invalid_grant when ended, mission_refused when suspended, no token, nothing counted", async (_label, op, missionError) => {
    const { templateId, evt, id } = await dispatched();
    as.kernel.transition(id, op);

    const [retry, issued] = await issuedDuring(() => send(templateId, evt));
    expect(retry.status, JSON.stringify(retry.body)).toBe(400);
    expect(retry.body.error).toBe(missionError === "suspended" ? "mission_refused" : "invalid_grant");
    expect(retry.body.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
    expect(retry.body.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);
    expect(retry.body.access_token).toBeUndefined();
    expect(issued).toBe(0);
    expect(as.kernel.get(id)?.derivation_count).toBe(1);
  });

  /**
   * Two identical requests, the first held inside its token save until the
   * second has had time to reach the handler; then both are released.
   */
  const concurrently = async (templateId: string, evt: string): Promise<[Awaited<ReturnType<typeof send>>, Awaited<ReturnType<typeof send>>]> => {
    let entered!: () => void;
    let release!: () => void;
    const ready = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    const save = as.provider.AccessToken.prototype.save;
    const spy = vi.spyOn(as.provider.AccessToken.prototype, "save").mockImplementationOnce(async function (this: unknown, ...args: unknown[]) {
      entered();
      await hold;
      return (save as (...a: unknown[]) => Promise<string>).apply(this, args);
    });
    try {
      const first = send(templateId, evt);
      await ready;
      const second = send(templateId, evt);
      await new Promise((resolve) => setTimeout(resolve, 300));
      release();
      return await Promise.all([first, second]);
    } finally {
      release();
      spy.mockRestore();
    }
  };

  it("concurrent retries after the delivered token expired recover one fresh delivery, counted once", async () => {
    const { templateId, evt, id } = await dispatched();
    const recorded = as.creationIdempotency.find("ap-agent", evt);
    as.creationIdempotency.recordDelivery("ap-agent", evt, { ...recorded?.delivery, exp: Math.floor(Date.now() / 1000) - 1 });

    const [first, second] = await concurrently(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(second.status, JSON.stringify(second.body)).toBe(200);
    expect(second.body.access_token).toBe(first.body.access_token);
    expect(as.kernel.get(id)?.derivation_count).toBe(2);
  });

  it("concurrent first Dispatches under one dispatch_event_id create one instance and deliver one token, counted once", async () => {
    const templateId = await newTemplate();
    const evt = `evt-recover-${seq++}`;
    const missions = as.kernel.allMissions().length;

    const [first, second] = await concurrently(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(second.status, JSON.stringify(second.body)).toBe(200);
    expect(second.body.mission_id).toBe(first.body.mission_id);
    expect(second.body.access_token).toBe(first.body.access_token);
    expect(as.kernel.allMissions().length).toBe(missions + 1);
    expect(as.kernel.get(first.body.mission_id as string)?.derivation_count).toBe(1);
  });

  it("a retry after containment narrowed the instance mints a token carrying only the narrowed authority, never the delivered one", async () => {
    const { templateId, evt, id, first } = await dispatched();
    const entry = first.authorization_details?.find((e) => e.actions.length > 1);
    expect(entry, JSON.stringify(first.authorization_details)).toBeDefined();
    const removed = entry?.actions[0] as string;
    as.kernel.contain(id, {
      event: { type: "tainted_read", source: "https://siem.example/detections", observed_at: "2026-07-02T00:00:00Z", event_id: `taint-dispatch-${seq++}` },
      remove: [{ resource: entry?.resource as string, actions: [removed] }],
    });

    const [retry, issued] = await issuedDuring(() => send(templateId, evt));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.access_token).not.toBe(first.access_token);
    expect(issued).toBe(1);
    expect(as.kernel.get(id)?.derivation_count).toBe(2);
    const carried = decodeJwt(retry.body.access_token as string).authorization_details as Array<{ actions: string[] }>;
    expect(carried.flatMap((e) => e.actions)).not.toContain(removed);
    expect(retry.body.authorization_details?.flatMap((e) => e.actions)).not.toContain(removed);
  });
});

