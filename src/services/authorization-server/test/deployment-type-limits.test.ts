/**
 * @spec mission#other-types, resource-access#entry-validation,
 * child-delegation#fanout (#2096, D1405): the delegation limits a client's
 * request is read by are `mission_resource_access`'s, so an entry of a
 * deployment-defined type is left to its own type's definition. Its own
 * `delegation` member, here a `max_depth` its definition admits as a string,
 * is restated unchanged and issued unchanged at Token Exchange narrowing, the
 * deferral initiation and the Dispatch Handoff, and an entry the type's
 * equality does not admit is refused by each route's subset check.
 */

import { type Server } from "node:http";
import {
  APPROVAL_FLOOR,
  AUTHORITY_SOURCES,
  CANONICAL_RESOURCE,
  DERIVATION_POLICY,
  demoReconciliationTemplate,
  DEV_SERVICE_TOKEN,
} from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DISPATCH_HANDOFF_TOKEN_TYPE } from "../src/adapters/dispatch-handoff.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14989;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const CLIENT = "types-limits-agent";
const TYPE = "urn:example:limits:records";
/** A deployment-defined entry whose own `delegation.max_depth` is a string, which `mission_resource_access` refuses. */
const ENTRY = { type: TYPE, resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"], delegation: { max_depth: "two" } };
/**
 * The same at a resource with no contract and no catalog action, so template
 * consent records it as it stands and a dispatched instance carries it.
 */
const HR = "http://localhost:4499/mcp";
const HR_ENTRY = { type: TYPE, resource: HR, actions: ["records:item.read"], delegation: { max_depth: "two" } };
const SESSIONS = new ApprovalSessionStore();

let as: BuiltAs;
let server: Server;
let clientKey: CryptoKey;
let dpop: CryptoKeyPair;
let seq = 0;

beforeAll(async () => {
  const keys = await generateKeyPair("ES256", { extractable: true });
  clientKey = keys.privateKey;
  dpop = await generateKeyPair("ES256", { extractable: true });
  const ceiling = [...DERIVATION_POLICY.ceiling, ENTRY, HR_ENTRY];
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    // A type whose definition admits any member, its own `delegation` included.
    additionalAuthorizationDetailsTypes: { [TYPE]: { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true } },
    derivationPolicy: { ...DERIVATION_POLICY, ceiling },
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT], ceiling } : e,
      ),
    },
    approvalFloor: {
      ...APPROVAL_FLOOR,
      classification: [
        ...APPROVAL_FLOOR.classification,
        { type: TYPE, resource: CANONICAL_RESOURCE, cross_domain: false, actions: { "payments:invoice.read": "consequential_read" } },
        { type: TYPE, resource: HR, cross_domain: false, actions: { "records:item.read": "consequential_read" } },
      ],
    },
    testClients: [
      {
        client_id: CLIENT,
        grant_types: ["authorization_code", "refresh_token", DEFERRED_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE, MISSION_DISPATCH_GRANT_TYPE],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
        authorization_details_types: ["mission_resource_access", TYPE],
      },
    ],
  } as never);
  server = as.provider.listen(PORT);
});

afterAll(() => {
  server?.close();
});

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);
}

async function dpopProof(extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htm: "POST", htu: `${ISSUER}/token`, jti: crypto.randomUUID(), iat: Math.floor(Date.now() / 1000), ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
    .sign(dpop.privateKey);
}

type TokenResponse = {
  status: number;
  body: { access_token?: string; error?: string; error_description?: string; deferral_code?: string; authorization_details?: unknown };
};

/** POST /token as the client, with a DPoP proof of its one key, retrying once with a server nonce. */
async function token(params: Record<string, string>): Promise<TokenResponse> {
  const send = async (extra: Record<string, unknown> = {}) =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as TokenResponse["body"] };
}

const detailsOf = (jwt: string | undefined): unknown => decodeJwt(jwt as string).authorization_details;

/** PAR, approval and the code grant: an active Mission approved for `ENTRY` alone, and its access token. */
async function mission(): Promise<{ id: string; accessToken: string }> {
  const jar = new Map<string, string>();
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const c of res.headers.getSetCookie()) {
      const [k, ...v] = (c.split(";")[0] as string).split("=");
      jar.set(k as string, v.join("="));
    }
  };
  const verifier = "types-limits-verifier-0123456789-0123456789-0123456789";
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: CANONICAL_RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
      }),
      authorization_details: JSON.stringify([ENTRY]),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const parBody = (await par.json()) as { request_uri?: string };
  expect(par.status, JSON.stringify(parBody)).toBe(201);
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: parBody.request_uri as string })}`, {
    redirect: "manual",
  });
  keep(res);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookie()), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  location = res.headers.get("location") as string;
  while (location?.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") as string;
  }
  const code = new URL(location).searchParams.get("code") as string;
  const issued = await token({
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    resource: CANONICAL_RESOURCE,
  });
  expect(issued.status, JSON.stringify(issued.body)).toBe(200);
  expect(detailsOf(issued.body.access_token)).toEqual([ENTRY]);
  const claims = decodeJwt(issued.body.access_token as string) as { mission: { id: string } };
  return { id: claims.mission.id, accessToken: issued.body.access_token as string };
}

/** A template whose ceiling is `HR_ENTRY` alone, and one instance dispatched under it, carrying it. */
async function instanceToken(): Promise<string> {
  const created = await fetch(`${ISSUER}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({
      ...demoReconciliationTemplate(ISSUER),
      ceiling: [HR_ENTRY],
      dispatchers: [CLIENT],
      approval_event_id: `types-limits-tmpl-${seq++}`,
    }),
  });
  const { template_id } = (await created.json()) as { template_id: string };
  expect(created.status).toBe(201);
  const dispatched = await token({
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id,
    mission_intent: JSON.stringify({
      intent: { goal: "Read HR records", target_resources: [HR], expires_at: FIXTURE_EXPIRES_AT },
    }),
    dispatch_event_id: `types-limits-evt-${seq++}`,
  });
  expect(dispatched.status, JSON.stringify(dispatched.body)).toBe(200);
  expect(detailsOf(dispatched.body.access_token)).toEqual([HR_ENTRY]);
  return dispatched.body.access_token as string;
}

describe("an entry of a deployment-defined type is left to its own definition by the delegation limit reader (@spec mission#other-types, resource-access#entry-validation, #2096, D1405)", () => {
  it("Token Exchange narrowing issues the entry restated unchanged, its own string max_depth included, and refuses one its type's equality does not admit by the subset check", async () => {
    const m = await mission();
    const exchange = (details: unknown) =>
      token({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: m.accessToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        resource: CANONICAL_RESOURCE,
        authorization_details: JSON.stringify(details),
      });
    const same = await exchange([ENTRY]);
    expect(same.status, JSON.stringify(same.body)).toBe(200);
    expect(detailsOf(same.body.access_token)).toEqual([ENTRY]);

    const changed = await exchange([{ ...ENTRY, delegation: { max_depth: "three" } }]);
    expect(changed.status, JSON.stringify(changed.body)).toBe(400);
    expect(changed.body.error).toBe("invalid_authorization_details");
    expect(changed.body.error_description).toBe("requested authorization_details exceed the presented token's authority");
  });

  it("the deferral initiation opens a deferral for the entry restated unchanged, whose token carries it unchanged, and refuses one its type's equality does not admit by the subset check", async () => {
    const m = await mission();
    const initiate = (requested: unknown) =>
      token({ grant_type: DEFERRED_GRANT_TYPE, deferred_authorization: JSON.stringify({ mission_id: m.id, requested }) });
    const opened = await initiate([ENTRY]);
    expect(opened.status, JSON.stringify(opened.body)).toBe(400);
    expect(opened.body.error).toBe("authorization_pending");
    const code = opened.body.deferral_code as string;
    expect(code).toBeDefined();
    as.deferrals.approve(code, new Date(Date.now() + 120_000).toISOString());
    const redeemed = await token({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(detailsOf(redeemed.body.access_token)).toEqual([ENTRY]);

    const changed = await initiate([{ ...ENTRY, delegation: { max_depth: "three" } }]);
    expect(changed.status, JSON.stringify(changed.body)).toBe(400);
    expect(changed.body.error).toBe("invalid_authorization_details");
    expect(changed.body.error_description).toBe("requested authority is not within the active Mission; use Expansion to widen");
    expect(changed.body.deferral_code).toBeUndefined();
  });

  it("the Dispatch Handoff hands off the entry restated unchanged, its grant carrying it unchanged, and refuses one its type's equality does not admit by the subset check", async () => {
    const instance = await instanceToken();
    const handoff = (details: unknown) =>
      token({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: instance,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
        authorization_details: JSON.stringify(details),
      });
    const same = await handoff([HR_ENTRY]);
    expect(same.status, JSON.stringify(same.body)).toBe(200);
    expect(detailsOf(same.body.access_token)).toEqual([HR_ENTRY]);

    const changed = await handoff([{ ...HR_ENTRY, delegation: { max_depth: "three" } }]);
    expect(changed.status, JSON.stringify(changed.body)).toBe(400);
    expect(changed.body.error).toBe("invalid_authorization_details");
    expect(changed.body.error_description).toBe("requested authorization_details exceed the presented token's authority");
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
      const created = await fetch(`${ISSUER}/templates`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
        body: JSON.stringify({
          ...demoReconciliationTemplate(ISSUER),
          ceiling: [entry, HR_ENTRY],
          dispatchers: [CLIENT],
          approval_event_id: `types-limits-no-action-${seq++}`,
        }),
      });
      const text = await created.text();
      said.push(`${label}: ${created.status} ${text.slice(0, 240)}`);
      const body = (() => {
        try {
          return JSON.parse(text) as { error?: string; template_id?: string };
        } catch {
          return { error: text.slice(0, 60) };
        }
      })();
      let dispatched: unknown = null;
      if (body.template_id !== undefined) {
        const d = await token({
          grant_type: MISSION_DISPATCH_GRANT_TYPE,
          template_id: body.template_id,
          mission_intent: JSON.stringify({ intent: { goal: "Read HR records", target_resources: [HR], expires_at: FIXTURE_EXPIRES_AT } }),
          dispatch_event_id: `types-limits-no-action-evt-${seq++}`,
        });
        said.push(`${label} dispatch: ${d.status} ${JSON.stringify(d.body).slice(0, 240)}`);
        dispatched = [d.status, d.body.error, d.status === 200 ? detailsOf(d.body.access_token) : undefined];
      }
      outcomes[label] = { created: [created.status, body.error, body.template_id === undefined ? undefined : "created"], dispatched };
    }
    const leftAsItStands = { created: [201, undefined, "created"], dispatched: [200, undefined, [HR_ENTRY]] };
    expect(outcomes, said.join("\n")).toEqual({ "absent actions": leftAsItStands, "empty actions": leftAsItStands });
  });
});
