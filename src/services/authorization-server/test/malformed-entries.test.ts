/**
 * @spec mission#authority-proposal, mission#other-types, resource-access#entry-validation
 * (D1497 item 3): a malformed authorization details entry is refused, never
 * a 500 and never stored.
 *
 * A template ceiling entry that is not a JSON object (`null`, a number, a
 * string, an array), or one holding a nested `null` member, is refused at
 * POST /templates and POST /templates/proposals, and no template or proposal
 * is created. A type name inherited from the JavaScript object prototype
 * (`constructor`, `toString`, `hasOwnProperty`, `__proto__`), sent by a
 * client that registers no `authorization_details_types` list, is refused
 * `invalid_authorization_details` at PAR, never a 500 and never accepted: a
 * client registering none is given an empty list (oidc-provider 9.10.0
 * consts/client_attributes.js), which allows no type. The authorization
 * endpoint requires PAR, so it refuses before reading the parameter.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE, demoReconciliationTemplate, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { type CryptoKey, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
/** A client registering no authorization_details_types list. */
const CLIENT = "malformed-entries-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const PROTOTYPE_NAMES = ["constructor", "toString", "hasOwnProperty", "__proto__"];

let server: Server;
let issuer: string;
let as: BuiltAs;
let clientKey: CryptoKey;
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
  as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT] } : e)),
    },
    testClients: [
      {
        client_id: CLIENT,
        grant_types: ["authorization_code"],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
      },
    ],
  } as never);
  server.on("request", as.provider.callback());
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  controlledClock.restore();
});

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

/** The status, error and description an endpoint answered; the text's head where it is not JSON. */
async function answerOf(
  res: Response,
): Promise<{ status: number; error: unknown; description: unknown; proposal_id?: unknown; template_id?: unknown; request_uri?: unknown }> {
  const text = await res.text();
  try {
    const body = JSON.parse(text) as Record<string, unknown>;
    return {
      status: res.status,
      error: body.error,
      description: body.error_description,
      ...(body.proposal_id !== undefined ? { proposal_id: body.proposal_id } : {}),
      ...(body.template_id !== undefined ? { template_id: body.template_id } : {}),
      ...(body.request_uri !== undefined ? { request_uri: body.request_uri } : {}),
    };
  } catch {
    return { status: res.status, error: text.slice(0, 60), description: undefined };
  }
}

const templateCount = () => (as.templateStore.db.prepare("SELECT COUNT(*) AS n FROM templates").get() as { n: number }).n;

/** The demo read-only reconciliation template with `ceiling`, under a fresh approval event. */
const templateBody = (ceiling: unknown[]): Record<string, unknown> => ({
  ...demoReconciliationTemplate(issuer),
  ceiling,
  approval_event_id: `malformed-entries-${seq++}`,
});

const postJson = (path: string, body: unknown) =>
  fetch(`${issuer}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify(body),
  });

describe("a template ceiling entry that is not a JSON object, or holds a nested null, is refused and nothing is created (@spec resource-access#entry-validation, mission#authority-proposal, D1497)", () => {
  const valid = () => (demoReconciliationTemplate("http://unused").ceiling as unknown[])[0] as Record<string, unknown>;
  const cases = (): Array<[string, unknown[]]> => [
    ["[null]", [null]],
    ["[1]", [1]],
    ['["x"]', ["x"]],
    ["[[null]]", [[null]]],
    ["an entry's actions [null]", [{ ...valid(), actions: [null] }]],
    ["an entry's constraints null", [{ ...valid(), constraints: null }]],
    ["an entry's delegation null", [{ ...valid(), delegation: null }]],
    ["an entry's constraints.vendors [null]", [{ ...valid(), constraints: { vendors: [null] } }]],
    ["an entry's constraints.max_amount null", [{ ...valid(), constraints: { vendors: ["acme"], max_amount: null } }]],
    ["an entry's resource null", [{ ...valid(), resource: null }]],
    ["an entry's type null", [{ ...valid(), type: null }]],
    ["a valid entry, then null", [valid(), null]],
  ];
  const refused = (answer: { status: number; error: unknown }) =>
    answer.status === 400 && (answer.error === "invalid_authorization_details" || answer.error === "invalid_request");

  it("POST /templates answers 400 invalid_authorization_details or invalid_request, never a 500, and stores no template", async () => {
    const outcomes: Record<string, unknown> = {};
    const expected: Record<string, unknown> = {};
    for (const [label, ceiling] of cases()) {
      const before = templateCount();
      const answer = await answerOf(await postJson("/templates", templateBody(ceiling)));
      outcomes[label] = { refused: refused(answer), created: templateCount() - before, answer };
      expected[label] = { refused: true, created: 0, answer };
    }
    expect(outcomes).toEqual(expected);
  });

  it("POST /templates/proposals answers the same, never a 500, and opens no proposal", async () => {
    const outcomes: Record<string, unknown> = {};
    const expected: Record<string, unknown> = {};
    for (const [label, ceiling] of cases()) {
      const { approver: _approver, approval_event_id: _event, issuer: _issuer, ...body } = templateBody(ceiling);
      const answer = await answerOf(await postJson("/templates/proposals", body));
      outcomes[label] = { refused: refused(answer), proposal: answer.proposal_id ?? null, answer };
      expected[label] = { refused: true, proposal: null, answer };
    }
    expect(outcomes).toEqual(expected);
  });

  it("a non-object ceiling entry is refused invalid_authorization_details naming the entry, at both routes", async () => {
    const outcomes: Record<string, unknown> = {};
    const expected: Record<string, unknown> = {};
    for (const [label, ceiling] of [["[null]", [null]], ["[1]", [1]], ['["x"]', ["x"]], ["[[null]]", [[null]]]] as const) {
      const created = await answerOf(await postJson("/templates", templateBody([...ceiling])));
      const { approver: _a, approval_event_id: _e, issuer: _i, ...body } = templateBody([...ceiling]);
      const proposed = await answerOf(await postJson("/templates/proposals", body));
      outcomes[label] = { created: [created.status, created.error, created.description], proposed: [proposed.status, proposed.error, proposed.description] };
      // The intake's own refusal of a member that is not an object (lib/shared/check_rar.js 9.10.0).
      const said = [400, "invalid_authorization_details", "ceiling[0] authorization_details parameter members should be a JSON object"];
      expected[label] = { created: said, proposed: said };
    }
    expect(outcomes).toEqual(expected);
  });
});

describe("a type name the JavaScript object prototype carries, from a client registering no types list, is refused as a type that client may not use (@spec mission#other-types, mission#authority-proposal, D1497)", () => {
  const entryOf = (type: string) => ({ type, resource: RESOURCE, actions: ["payments:invoice.read"] });
  const intent = () => JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT } });

  it("PAR refuses each invalid_authorization_details, never a 500 and never accepted", async () => {
    // Pairs, not an object keyed by type: `__proto__` as a key would set the prototype.
    const outcomes: Array<[string, unknown]> = [];
    const expected: Array<[string, unknown]> = [];
    for (const type of PROTOTYPE_NAMES) {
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
          mission_intent: intent(),
          authorization_details: JSON.stringify([entryOf(type)]),
          client_assertion: await clientAssertion(),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
      const answer = await answerOf(res);
      outcomes.push([type, { answer: [answer.status, answer.error], pushed: typeof answer.request_uri === "string" }]);
      expected.push([type, { answer: [400, "invalid_authorization_details"], pushed: false }]);
    }
    expect(outcomes).toEqual(expected);
  });

  it("the authorization endpoint, without PAR, refuses each before reading authorization_details (PAR is required), never a 500", async () => {
    // Pairs, not an object keyed by type: `__proto__` as a key would set the prototype.
    const outcomes: Array<[string, unknown]> = [];
    const expected: Array<[string, unknown]> = [];
    for (const type of PROTOTYPE_NAMES) {
      const res = await fetch(
        `${issuer}/auth?${new URLSearchParams({
          client_id: CLIENT,
          response_type: "code",
          redirect_uri: REDIRECT_URI,
          resource: RESOURCE,
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
          mission_intent: intent(),
          authorization_details: JSON.stringify([entryOf(type)]),
        })}`,
        { redirect: "manual" },
      );
      const location = res.headers.get("location");
      const params = location ? new URL(location).searchParams : new URLSearchParams();
      outcomes.push([type, [res.status, params.get("error"), params.get("error_description")]]);
      expected.push([type, [303, "invalid_request", "Pushed Authorization Request must be used"]]);
    }
    expect(outcomes).toEqual(expected);
  });
});
