/**
 * @spec intent#envelope, intent#processing, intent#ceiling, intent#intent-hash:
 * Submission envelope intake at PAR on the Mission Record configuration with
 * the issuance-only capability set. An envelope that is not I-JSON is refused
 * `invalid_request` in both carriages rather than adapted. The Intent's
 * members are held to their definitions (`expires_at` an RFC 3339
 * `date-time`, `purpose` an absolute URI, `goal` at most 4096 code points,
 * `goal_lang` a BCP 47 tag). An entry of a deployment-defined type names a
 * resource through each `locations` value and through `resource`, each among
 * `target_resources`. The size bounds refuse `invalid_request`, and a request
 * failing an earlier step is refused with that step's error.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import type { Server } from "node:http";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { CompactSign, type CryptoKey, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  type DeploymentDefinedType,
  type ProviderCapability,
  registerIntentSubmissionEvidenceType,
  unregisterIntentSubmissionEvidenceType,
} from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { CONTROLLED_CLOCK_MS } from "./controlled-clock.helper.js";

const PORT = 14963;
const ISSUER = `http://localhost:${PORT}`;
const TYPES_PORT = 14970;
const TYPES_ISSUER = `http://localhost:${TYPES_PORT}`;
const CLIENT = "ap-agent";
const TYPES_CLIENT = "intent-intake-types-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();

/** The issuance-only capability set: the configuration that advertises `mission_intent_supported`. */
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);

/** A week after the controlled instant. */
const EXPIRES_AT = new Date(CONTROLLED_CLOCK_MS + 7 * 86_400_000).toISOString().replace(".000Z", "Z");
const INTENT = { goal: "Reconcile Q3 invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT };
const ENVELOPE = { intent: INTENT };

/** An evidence type this file registers, whose every entry passes verification. */
const PASSING_EVIDENCE = "urn:test:intent-intake:passing-evidence";
/** An evidence type no server supports. */
const UNSUPPORTED_EVIDENCE = "urn:test:intent-intake:unsupported-evidence";

/** A second target and a resource outside every Intent in this file. */
const SECOND_TARGET = "https://records.example/api";
const OUTSIDE = "https://outside.example/api";

/** A deployment-defined type: `type`, `actions` (required, non-empty), and optional `resource` and `locations`. */
const RECORDS_TYPE = "urn:example:intent-intake:records";
const RECORDS: DeploymentDefinedType = {
  resourceKeyed: true,
  metadata: { schema: { type: "object" } },
  validate(entry) {
    const extra = Object.keys(entry).find((m) => !["type", "resource", "locations", "actions"].includes(m));
    if (extra !== undefined) return `${extra} is not a member of ${RECORDS_TYPE}`;
    const actions = entry.actions;
    if (!Array.isArray(actions) || actions.length === 0 || !actions.every((a) => typeof a === "string" && a.length > 0)) {
      return "actions must be a non-empty array of non-empty strings";
    }
    return undefined;
  },
};

/**
 * A deployment-defined type whose optional `parameters` member admits any JSON
 * value, so a number anywhere in it is refused, if at all, by the generic
 * I-JSON check alone: `type`, `resource`, `actions` (required, non-empty) and
 * `parameters`.
 */
const PARAMETERS_TYPE = "urn:example:intent-intake:parameters";
const PARAMETERS: DeploymentDefinedType = {
  resourceKeyed: true,
  metadata: { schema: { type: "object" } },
  validate(entry) {
    const extra = Object.keys(entry).find((m) => !["type", "resource", "actions", "parameters"].includes(m));
    if (extra !== undefined) return `${extra} is not a member of ${PARAMETERS_TYPE}`;
    const actions = entry.actions;
    if (!Array.isArray(actions) || actions.length === 0 || !actions.every((a) => typeof a === "string" && a.length > 0)) {
      return "actions must be a non-empty array of non-empty strings";
    }
    return undefined;
  },
};

const PKCE_VERIFIER = "intent-intake-verifier-0123456789-0123456789-0123456789";

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
let typesAs: BuiltAs;
let typesServer: Server;
let typesKey: CryptoKey;

beforeAll(async () => {
  registerIntentSubmissionEvidenceType(PASSING_EVIDENCE, {
    validate() {},
    async verify() {
      return {};
    },
  });
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    issuer: ISSUER,
    capabilities: ISSUANCE_ONLY,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;

  const keys = await generateKeyPair("ES256", { extractable: true });
  typesKey = keys.privateKey;
  const pub = { ...(await exportJWK(keys.publicKey)), kid: `${TYPES_CLIENT}-auth`, alg: "ES256" };
  typesAs = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: TYPES_CLIENT, scopes: ["mission:read"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [TYPES_CLIENT] }],
    },
    issuer: TYPES_ISSUER,
    capabilities: ISSUANCE_ONLY,
    additionalAuthorizationDetailsTypes: { [RECORDS_TYPE]: RECORDS, [PARAMETERS_TYPE]: PARAMETERS },
    testClients: [
      {
        client_id: TYPES_CLIENT,
        // Issued refresh tokens, so its Missions are `refresh`: the record
        // policy lets it read, not end, so it could be given no other form;
        // the client credentials grant that policy needs is its own
        // (@spec mission-base#lineage, mission-base#management, #2095, D1411).
        grant_types: ["authorization_code", "refresh_token", "client_credentials"],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        authorization_details_types: ["mission_resource_access", RECORDS_TYPE, PARAMETERS_TYPE],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [pub] },
      },
    ],
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
  });
  typesServer = typesAs.provider.listen(TYPES_PORT);
});

afterAll(() => {
  server?.close();
  typesServer?.close();
  unregisterIntentSubmissionEvidenceType(PASSING_EVIDENCE);
  controlledClock.restore();
});

type Pushed = { status: number; body: Record<string, unknown> };

async function pkceChallenge(): Promise<string> {
  return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER))).toString("base64url");
}

/** The authorization request parameters, in the form or inside a Request Object. */
async function authorizationParams(): Promise<Record<string, string>> {
  return {
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    code_challenge: await pkceChallenge(),
    code_challenge_method: "S256",
    login_hint: "alice",
  };
}

async function clientAssertion(issuer = ISSUER, client = CLIENT, key = agentKey): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(key);
}

/** The claims of a Request Object for the client, with the given extra claims. */
async function requestObjectClaims(claims: Record<string, unknown>): Promise<Record<string, unknown>> {
  return { client_id: CLIENT, ...(await authorizationParams()), mission_expires_in: 600, ...claims };
}

/** A Request Object signed with the client's registered key. */
async function signedRequestObject(claims: Record<string, unknown>): Promise<string> {
  return new SignJWT(await requestObjectClaims(claims))
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("1m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

/** A Request Object signed over exactly these payload bytes. */
async function signedRawRequestObject(payload: Uint8Array): Promise<string> {
  return new CompactSign(payload).setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" }).sign(agentKey);
}

/** POST an exact form body to the pushed authorization request endpoint. */
async function postPar(body: string, issuer = ISSUER): Promise<Pushed> {
  const res = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** The form body of one pushed authorization request, authenticated by the client's assertion. */
async function formBody(form: Record<string, string>): Promise<string> {
  return new URLSearchParams({
    client_id: CLIENT,
    ...form,
    client_assertion: await clientAssertion(),
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  }).toString();
}

/** A push carrying the form parameter `mission_intent` with this exact value, and a proposal when given. */
async function pushForm(missionIntent: string, proposal?: unknown): Promise<Pushed> {
  return postPar(
    await formBody({
      ...(await authorizationParams()),
      mission_intent: missionIntent,
      mission_expires_in: "600",
      ...(proposal === undefined ? {} : { authorization_details: JSON.stringify(proposal) }),
    }),
  );
}

/** A push whose signed Request Object carries this `mission_intent` claim. */
async function pushCarrying(missionIntent: unknown): Promise<Pushed> {
  return postPar(await formBody({ request: await signedRequestObject({ mission_intent: missionIntent }) }));
}

/** A push to the deployment-type server carrying this envelope and proposal in the form. */
async function pushTypes(envelope: unknown, proposal: unknown): Promise<Pushed> {
  return postPar(
    new URLSearchParams({
      client_id: TYPES_CLIENT,
      ...(await authorizationParams()),
      mission_intent: JSON.stringify(envelope),
      mission_expires_in: "600",
      authorization_details: JSON.stringify(proposal),
      client_assertion: await clientAssertion(TYPES_ISSUER, TYPES_CLIENT, typesKey),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
    TYPES_ISSUER,
  );
}

/** The push was refused with this error, status 400, and no request_uri. */
function expectRefused(res: Pushed, error: string, label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(400);
  expect(res.body.error, `${label}: ${JSON.stringify(res.body)}`).toBe(error);
  expect(res.body.request_uri, label).toBeUndefined();
}

/** The push was accepted with a request_uri. */
function expectAccepted(res: Pushed, label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(201);
  expect(res.body.request_uri, label).toEqual(expect.any(String));
}

/**
 * Redeem the request_uri, render the approval and approve it; returns the
 * Mission Record the approval created.
 */
async function approve(requestUri: string) {
  const cookies = new Map<string, string>();
  const cookieHeader = () => [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, {
    redirect: "manual",
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const page = await fetch(`${ISSUER}/interaction/${uid}`, { headers: { cookie: floorApprovalHeaders(SESSIONS, uid, cookieHeader()).cookie as string } });
  const html = await page.text();
  expect(page.status, html.slice(0, 400)).toBe(200);
  const decideHeaders = { ...floorApprovalHeaders(SESSIONS, uid, cookieHeader()), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  return as.kernel.findByApprovalEvent(`apev_${uid}`);
}

/** The envelope with these Intent members replaced. */
const withIntent = (members: Record<string, unknown>) => ({ intent: { ...INTENT, ...members } });

/**
 * Text that is not I-JSON: an unpaired surrogate of each kind, and
 * noncharacters from U+FDD0 to U+FDEF and at U+nFFFE and U+nFFFF in the Basic
 * Multilingual Plane, an astral plane, and the last plane.
 */
const NOT_IJSON: [label: string, text: string][] = [
  ["an unpaired high surrogate", "a\ud800b"],
  ["an unpaired low surrogate", "a\udc00b"],
  ["a high surrogate at the end", "ab\udbff"],
  ["U+FDD0", "a﷐b"],
  ["U+FDEF", "a﷯b"],
  ["U+FFFE", "a￾b"],
  ["U+FFFF", "a￿b"],
  ["U+1FFFE", "a\ud83f\udffeb"],
  ["U+10FFFF", "a\udbff\udfffb"],
];

/** Envelopes holding the text in a string value (`goal`, `task_bounds`) and in a member name (of an evidence entry). */
function envelopesHolding(text: string): [where: string, envelope: unknown][] {
  return [
    ["goal", withIntent({ goal: text })],
    ["task_bounds", withIntent({ task_bounds: ["within budget", text] })],
    ["an evidence entry's member name", { intent: INTENT, evidence: [{ type: PASSING_EVIDENCE, [text]: "x" }] }],
  ];
}

describe("Submission envelope intake refuses an envelope that is not I-JSON (@spec intent#intent-hash, intent#processing)", () => {
  it("refuses, in the form carriage, an envelope whose string value or member name holds an unpaired surrogate or a noncharacter, with invalid_request", async () => {
    for (const [what, text] of NOT_IJSON) {
      for (const [where, envelope] of envelopesHolding(text)) {
        // JSON.stringify writes an unpaired surrogate as its \u escape and a noncharacter as itself.
        expectRefused(await pushForm(JSON.stringify(envelope)), "invalid_request", `${what} in ${where}`);
      }
    }
    // A noncharacter written as its JSON escape is refused the same way.
    const escaped = JSON.stringify(withIntent({ goal: "a" })).replace('"goal":"a"', '"goal":"a\\ufdd0"');
    expectRefused(await pushForm(escaped), "invalid_request", "an escaped U+FDD0 in goal");
  });

  it("refuses, in the Request Object carriage, a mission_intent claim whose string value or member name holds an unpaired surrogate or a noncharacter, with invalid_request", async () => {
    for (const [what, text] of NOT_IJSON) {
      for (const [where, envelope] of envelopesHolding(text)) {
        expectRefused(await pushCarrying(envelope), "invalid_request", `${what} in ${where}`);
      }
    }
  });

  it("accepts an astral character, written as itself or as an escaped surrogate pair, in both carriages", async () => {
    const astral = "Reconcile Q3 invoices \ud83d\ude00";
    expectAccepted(await pushForm(JSON.stringify(withIntent({ goal: astral }))), "form, literal");
    const escapedPair = JSON.stringify(withIntent({ goal: "x" })).replace('"goal":"x"', '"goal":"Reconcile \\ud83d\\ude00"');
    expectAccepted(await pushForm(escapedPair), "form, escaped pair");
    expectAccepted(await pushCarrying(withIntent({ goal: astral })), "Request Object");
    const evidence = { intent: INTENT, evidence: [{ type: PASSING_EVIDENCE, [`member \ud83d\ude00`]: "\ud83d\ude00" }] };
    expectAccepted(await pushForm(JSON.stringify(evidence)), "form, evidence member name");
    expectAccepted(await pushCarrying(evidence), "Request Object, evidence member name");
  });

  it("refuses a form mission_intent whose percent-encoded bytes are not UTF-8 with invalid_request, rather than reading them as U+FFFD", async () => {
    const marker = "NOT-UTF8-MARKER";
    const body = async (bytes: string) =>
      (
        await formBody({
          ...(await authorizationParams()),
          mission_intent: JSON.stringify(withIntent({ goal: `Reconcile ${marker} invoices` })),
          mission_expires_in: "600",
        })
      ).replace(marker, bytes);
    for (const bytes of ["%FF", "%C3", "%ED%A0%80", "%C0%AF"]) {
      expectRefused(await postPar(await body(bytes)), "invalid_request", bytes);
    }
    // Control: the same body with a percent-encoded UTF-8 character is accepted.
    expectAccepted(await postPar(await body("%C3%A9")), "%C3%A9");
  });

  it("refuses a form mission_intent whose raw body bytes, written without percent-encoding, are not UTF-8 with invalid_request, rather than reading them as U+FFFD", async () => {
    const marker = "NOT-UTF8-MARKER";
    const encoder = new TextEncoder();
    const post = async (bytes: number[]) => {
      // A fresh body each time: the client assertion is single-use.
      const [before, after] = (
        await formBody({
          ...(await authorizationParams()),
          mission_intent: JSON.stringify(withIntent({ goal: `Reconcile ${marker} invoices` })),
          mission_expires_in: "600",
        })
      ).split(marker) as [string, string];
      const res = await fetch(`${ISSUER}/request`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new Uint8Array([...encoder.encode(before), ...bytes, ...encoder.encode(after)]),
      });
      return { status: res.status, body: (await res.json()) as Record<string, unknown> };
    };
    for (const bytes of [[0xff], [0xc3], [0xed, 0xa0, 0x80]]) {
      expectRefused(await post(bytes), "invalid_request", JSON.stringify(bytes));
    }
    // Control: the same body with a UTF-8 character written as itself is accepted.
    expectAccepted(await post([0xc3, 0xa9]), "raw U+00E9");
  });
});

describe("Request Object payload intake (@spec intent#intent-hash)", () => {
  it("refuses a Request Object whose payload bytes inside the mission_intent claim are not UTF-8 with invalid_request, rather than reading them as U+FFFD", async () => {
    const marker = "NOT-UTF8-MARKER";
    const exp = Math.floor(Date.now() / 1000) + 60;
    const claims = await requestObjectClaims({ iss: CLIENT, aud: ISSUER, exp, mission_intent: withIntent({ goal: `Reconcile ${marker} invoices` }) });
    const [before, after] = JSON.stringify(claims).split(marker) as [string, string];
    const encoder = new TextEncoder();
    for (const bytes of [[0xff], [0xc3], [0xed, 0xa0, 0x80]]) {
      const payload = new Uint8Array([...encoder.encode(before), ...bytes, ...encoder.encode(after)]);
      expectRefused(await postPar(await formBody({ request: await signedRawRequestObject(payload) })), "invalid_request", JSON.stringify(bytes));
    }
    // Control: the same payload with a UTF-8 character is accepted.
    const control = encoder.encode(`${before}\u00e9${after}`);
    expectAccepted(await postPar(await formBody({ request: await signedRawRequestObject(control) })), "U+00E9");
  });
});

describe("Intent member validation at PAR (@spec intent#envelope, intent#processing step 2)", () => {
  it("refuses an expires_at that is not an RFC 3339 date-time naming a real date and time, with invalid_request", async () => {
    for (const value of [
      "2026-11-09",
      "2026-11-09T12:00:00",
      "2026-11-09 12:00:00Z",
      "2026-11-09T12:00Z",
      "Mon, 09 Nov 2026 12:00:00 GMT",
      "2026-11-09T12:00:00+0200",
      "2026-11-9T12:00:00Z",
      "+002026-11-09T12:00:00Z",
      "2026-11-09T12:00:00.Z",
      "2027-02-29T12:00:00Z",
      "2026-11-31T12:00:00Z",
      "2026-13-09T12:00:00Z",
      "2026-11-09T24:00:00Z",
      "2026-11-09T12:60:00Z",
      "2026-11-09T12:00:00+24:00",
      "2026-11-09T12:00:00+02:60",
    ]) {
      expectRefused(await pushForm(JSON.stringify(withIntent({ expires_at: value }))), "invalid_request", value);
    }
  });

  it("refuses an expires_at at second 60 with invalid_request: RFC 3339 permits it only at an actual leap second, which this server cannot represent, and it never moves the deadline (a stated limitation, #2095)", async () => {
    // A positive leap second falls at 23:59:60 UTC at the end of June or December, and an offset moves it. date-literal: controlled-clock
    for (const value of ["2026-12-31T23:59:60Z", "2027-01-01T00:59:60+01:00", "2026-11-09T12:00:60Z"]) { // date-literal: controlled-clock
      expectRefused(await pushForm(JSON.stringify(withIntent({ expires_at: value }))), "invalid_request", value);
    }
  });

  it("accepts an expires_at with a numeric offset, fractional seconds, or a lowercase t and z, and approves the lowercase one", async () => {
    // Each value is after the controlled instant; 2028-02-29 is a leap day. date-literal: controlled-clock
    for (const value of ["2026-11-09T14:00:00+02:00", "2026-11-09T07:30:00-04:30", "2026-11-09T12:00:00.123456Z", "2028-02-29T12:00:00Z"]) {
      expectAccepted(await pushForm(JSON.stringify(withIntent({ expires_at: value }))), value);
    }
    const lower = await pushForm(JSON.stringify(withIntent({ expires_at: "2026-11-09t12:00:00.5z" })));
    expectAccepted(lower, "lowercase t and z");
    const record = await approve(lower.body.request_uri as string);
    expect(record?.intent?.expires_at).toBe("2026-11-09t12:00:00.5z");
  });

  it("refuses a purpose that is not an absolute URI with invalid_request, and accepts one that is", async () => {
    for (const purpose of ["Quarter-end close", "purpose/treasury-sweep", "", 17]) {
      expectRefused(await pushForm(JSON.stringify(withIntent({ purpose }))), "invalid_request", JSON.stringify(purpose));
    }
    for (const purpose of ["urn:example:purpose:treasury-sweep", "https://purpose.example/payables-close"]) {
      expectAccepted(await pushForm(JSON.stringify(withIntent({ purpose }))), purpose);
    }
  });

  it("counts goal in code points: 4096 are accepted and 4097 refused with invalid_request, astral characters included", async () => {
    for (const unit of ["g", "\ud83d\ude00"]) {
      expectAccepted(await pushForm(JSON.stringify(withIntent({ goal: unit.repeat(4096) }))), `4096 of ${unit}`);
      expectRefused(await pushForm(JSON.stringify(withIntent({ goal: unit.repeat(4097) }))), "invalid_request", `4097 of ${unit}`);
    }
  });

  it("refuses a goal_lang that is not a well-formed BCP 47 tag with invalid_request, and accepts one that is", async () => {
    for (const tag of ["en_US", "englishlanguage", "en-", "a-b", "en-US-u", "de-1996-1996", 17]) {
      expectRefused(await pushForm(JSON.stringify(withIntent({ goal_lang: tag }))), "invalid_request", JSON.stringify(tag));
    }
    for (const tag of ["en", "en-US", "zh-Hant-TW", "sr-Latn-RS-u-nu-latn", "x-private", "i-klingon"]) {
      expectAccepted(await pushForm(JSON.stringify(withIntent({ goal_lang: tag }))), tag);
    }
  });
});

describe("Deployment-defined types under the Intent ceiling (@spec intent#ceiling, Resources)", () => {
  const TARGETS = withIntent({ target_resources: [RESOURCE, SECOND_TARGET] });
  const entry = (members: Record<string, unknown>) => ({ type: RECORDS_TYPE, actions: ["records:read"], ...members });

  it("refuses an entry with a locations value outside target_resources with invalid_request", async () => {
    for (const [label, e] of [
      ["one location outside", entry({ locations: [OUTSIDE] })],
      ["one of two locations outside", entry({ locations: [RESOURCE, OUTSIDE] })],
      ["resource a target, a location outside", entry({ resource: RESOURCE, locations: [OUTSIDE] })],
      ["a location a target, resource outside", entry({ resource: OUTSIDE, locations: [RESOURCE] })],
    ] as const) {
      expectRefused(await pushTypes(TARGETS, [e]), "invalid_request", label);
    }
  });

  it("refuses an entry naming no resource, with neither resource nor locations or with empty locations, with invalid_request", async () => {
    expectRefused(await pushTypes(TARGETS, [entry({})]), "invalid_request", "neither");
    expectRefused(await pushTypes(TARGETS, [entry({ locations: [] })]), "invalid_request", "empty locations");
  });

  it("refuses an entry failing its type's definition with invalid_authorization_details, before the ceiling", async () => {
    expectRefused(await pushTypes(TARGETS, [entry({ resource: RESOURCE, actions: [] })]), "invalid_authorization_details", "no actions");
    expectRefused(await pushTypes(TARGETS, [entry({ locations: [OUTSIDE], tenant: "acme" })]), "invalid_authorization_details", "an unknown member and a location outside");
    expectRefused(await pushTypes(TARGETS, [entry({ actions: [] })]), "invalid_authorization_details", "no actions and no resource");
  });

  it("accepts an entry whose locations, and resource when present, are all among target_resources", async () => {
    expectAccepted(await pushTypes(TARGETS, [entry({ locations: [RESOURCE, SECOND_TARGET] })]), "locations only");
    expectAccepted(await pushTypes(TARGETS, [entry({ resource: SECOND_TARGET, locations: [RESOURCE] })]), "resource and locations");
    expectAccepted(await pushTypes(TARGETS, [entry({ resource: RESOURCE })]), "resource only");
  });
});

describe("Submission size bounds at PAR (@spec intent#envelope)", () => {
  it("refuses an envelope over the total byte bound with invalid_request and no request_uri", async () => {
    const envelope = withIntent({ task_bounds: ["x".repeat(65_536)] });
    const res = await pushForm(JSON.stringify(envelope));
    expectRefused(res, "invalid_request", "over 65536 bytes");
  });

  it("refuses target_resources and task_bounds over the array bound with invalid_request, and accepts them at the bound", async () => {
    const targets = (n: number) => Array.from({ length: n }, (_, i) => (i === 0 ? RESOURCE : `https://target-${i}.example/api`));
    const bounds = (n: number) => Array.from({ length: n }, (_, i) => `bound ${i}`);
    expectAccepted(await pushForm(JSON.stringify(withIntent({ target_resources: targets(64) }))), "64 targets");
    expectRefused(await pushForm(JSON.stringify(withIntent({ target_resources: targets(65) }))), "invalid_request", "65 targets");
    expectAccepted(await pushForm(JSON.stringify(withIntent({ task_bounds: bounds(64) }))), "64 task_bounds");
    expectRefused(await pushForm(JSON.stringify(withIntent({ task_bounds: bounds(65) }))), "invalid_request", "65 task_bounds");
  });

  it("refuses evidence over its entry-count bound or an entry over its size bound with invalid_request, and accepts it at the bounds", async () => {
    const entries = (n: number) => Array.from({ length: n }, (_, i) => ({ type: PASSING_EVIDENCE, n: i }));
    expectAccepted(await pushForm(JSON.stringify({ intent: INTENT, evidence: entries(8) })), "8 entries");
    expectRefused(await pushForm(JSON.stringify({ intent: INTENT, evidence: entries(9) })), "invalid_request", "9 entries");
    // The entry's serialization is 16384 bytes, then one more.
    const sized = (bytes: number) => {
      const base = JSON.stringify({ type: PASSING_EVIDENCE, pad: "" }).length;
      return { type: PASSING_EVIDENCE, pad: "p".repeat(bytes - base) };
    };
    expectAccepted(await pushForm(JSON.stringify({ intent: INTENT, evidence: [sized(16_384)] })), "16384 bytes");
    expectRefused(await pushForm(JSON.stringify({ intent: INTENT, evidence: [sized(16_385)] })), "invalid_request", "16385 bytes");
  });
});

describe("Processing order at PAR (@spec intent#processing)", () => {
  const unsupported = [{ type: UNSUPPORTED_EVIDENCE }];

  it("an unsupported evidence entry alone is refused at the evidence step, with invalid_mission_intent_evidence", async () => {
    expectRefused(await pushForm(JSON.stringify({ intent: INTENT, evidence: unsupported })), "invalid_mission_intent_evidence", "unsupported evidence");
  });

  it("an Intent member failing validation together with an unsupported evidence entry is refused at step 2, with invalid_request", async () => {
    for (const members of [{ expires_at: "2026-11-09" }, { expires_at: "2027-02-29T12:00:00Z" }, { purpose: "Quarter-end close" }]) {
      const envelope = { intent: { ...INTENT, ...members }, evidence: unsupported };
      expectRefused(await pushForm(JSON.stringify(envelope)), "invalid_request", JSON.stringify(members));
    }
  });

  it("a proposed entry outside target_resources together with an unsupported evidence entry is refused at step 3, with invalid_request", async () => {
    const outside = [{ type: "mission_resource_access", resource: OUTSIDE, actions: ["payments:invoice.read"] }];
    expectRefused(await pushForm(JSON.stringify({ intent: INTENT, evidence: unsupported }), outside), "invalid_request", "outside the targets");
  });
});

describe("authorization_details that is not I-JSON or has duplicate member names is refused invalid_authorization_details (@spec commitments#authority-commitment, #2095)", () => {
  const entry = `"type":"mission_resource_access","resource":${JSON.stringify(RESOURCE)},"actions":["payments:invoice.read"]`;
  /** A push carrying the Submission envelope and this exact `authorization_details` text. */
  const pushRaw = async (proposal: string, envelope = JSON.stringify(ENVELOPE)): Promise<Pushed> =>
    postPar(
      await formBody({ ...(await authorizationParams()), mission_intent: envelope, mission_expires_in: "600", authorization_details: proposal }),
    );

  it("accepts the proposal written without a fault, the control for the refusals below", async () => {
    expectAccepted(await pushRaw(`[{${entry}}]`), "control");
  });

  it("refuses a proposal with a duplicate member name in an entry, or in an object an entry holds, and creates no request", async () => {
    // Each is accepted written once: the duplicate alone refuses it.
    expectAccepted(await pushRaw(`[{${entry},"delegation":{"max_depth":1}}]`), "control: the nested object written once");
    for (const proposal of [
      `[{${entry},"delegation":{"max_depth":1,"max_depth":1}}]`,
      `[{${entry},"type":"mission_resource_access"}]`,
    ]) {
      expectRefused(await pushRaw(proposal), "invalid_authorization_details", proposal);
    }
  });

  it("refuses a proposal holding an unpaired surrogate or a noncharacter in a string value its type would otherwise accept", async () => {
    // The deployment-defined type admits any non-empty action string, so only the I-JSON check refuses these.
    const targets = withIntent({ target_resources: [RESOURCE] });
    const records = (action: string) => [{ type: RECORDS_TYPE, resource: RESOURCE, actions: ["records:read", action] }];
    expectAccepted(await pushTypes(targets, records("records:list")), "control: a second action");
    for (const action of ["records:\ud800", "records:\udfff.read", "records:\ufdd0", "records:\udbff\udffe"]) {
      expectRefused(await pushTypes(targets, records(action)), "invalid_authorization_details", JSON.stringify(action));
    }
  });

  it("refuses a Request Object whose authorization_details claim holds an unpaired surrogate or a noncharacter in a string value its type would otherwise accept, and accepts it without the fault", async () => {
    const records = (action: string) => [{ type: RECORDS_TYPE, resource: RESOURCE, actions: ["records:read", action] }];
    const pushObject = async (action: string): Promise<Pushed> => {
      const request = await new SignJWT({
        client_id: TYPES_CLIENT,
        ...(await authorizationParams()),
        mission_expires_in: 600,
        mission_intent: withIntent({ target_resources: [RESOURCE] }),
        authorization_details: records(action),
      })
        .setProtectedHeader({ alg: "ES256", kid: `${TYPES_CLIENT}-auth` })
        .setIssuer(TYPES_CLIENT)
        .setAudience(TYPES_ISSUER)
        .setIssuedAt()
        .setExpirationTime("1m")
        .setJti(crypto.randomUUID())
        .sign(typesKey);
      return postPar(
        new URLSearchParams({
          client_id: TYPES_CLIENT,
          request,
          client_assertion: await clientAssertion(TYPES_ISSUER, TYPES_CLIENT, typesKey),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
        TYPES_ISSUER,
      );
    };
    expectAccepted(await pushObject("records:list"), "control: a second action");
    for (const action of ["records:\ud800", "records:\ufdd0"]) {
      expectRefused(await pushObject(action), "invalid_authorization_details", JSON.stringify(action));
    }
  });

  it("refuses a duplicate member name in the Submission envelope at Intent step 1, with invalid_request, even beside a faulty proposal", async () => {
    const envelope = `{"intent":${JSON.stringify(INTENT)},"intent":${JSON.stringify(INTENT)}}`;
    expectRefused(await pushRaw(`[{${entry},"type":"mission_resource_access"}]`, envelope), "invalid_request", "envelope duplicate");
  });

  it("refuses a number beyond the binary64 range in an integer member the Intent or mission_resource_access defines, in the form and in a Request Object, and accepts each integer member written as an integer (@spec intent#intent-hash, commitments#algorithm, #2095)", async () => {
    // 1e400 parses to a non-finite value. Every number the Intent and mission_resource_access define is an
    // integer; the generic I-JSON check refuses this one in both carriages before the member's own check,
    // with the error of the place it is in.
    const intentWith = (limit: string) => `{"intent":${JSON.stringify(INTENT).slice(0, -1)},"requested_derivation_limit":${limit}}}`;
    const delegation = (n: string) => [
      ["max_depth", `${entry},"delegation":{"max_depth":${n}}`],
      ["max_children", `${entry},"delegation":{"max_depth":1,"children":{"max_children":${n}}}`],
      ["max_child_depth", `${entry},"delegation":{"max_depth":1,"children":{"max_child_depth":${n}}}`],
    ] as const;
    const object = (intent: string, proposal: string) => objectPayload(`"mission_intent":${intent}`, proposalClaim(proposal));
    expectAccepted(await pushRaw(`[{${entry}}]`, intentWith("1")), "control: form, requested_derivation_limit");
    expectAccepted(await pushObjectText(await object(intentWith("1"), entry)), "control: Request Object, requested_derivation_limit");
    for (const [member, proposal] of delegation("1")) {
      expectAccepted(await pushRaw(`[{${proposal}}]`), `control: form, ${member}`);
      expectAccepted(await pushObjectText(await object(JSON.stringify(ENVELOPE), proposal)), `control: Request Object, ${member}`);
    }
    expectRefused(await pushRaw(`[{${entry}}]`, intentWith("1e400")), "invalid_request", "form: requested_derivation_limit");
    expectRefused(await pushObjectText(await object(intentWith("1e400"), entry)), "invalid_request", "Request Object: requested_derivation_limit");
    for (const [member, proposal] of delegation("1e400")) {
      expectRefused(await pushRaw(`[{${proposal}}]`), "invalid_authorization_details", `form: ${member}`);
      expectRefused(await pushObjectText(await object(JSON.stringify(ENVELOPE), proposal)), "invalid_authorization_details", `Request Object: ${member}`);
    }
  });

  it("refuses requested_derivation_limit and the three delegation limits unless each is a safe integer written as an integer: beyond 2^53 - 1, or a fraction binary64 rounds to an integer, refused in the form and in a Request Object, as is a requested_derivation_limit below 1, with invalid_request; 1.0, 1e0 and 2^53 - 1 accepted (@spec derivation-limits#requested-limit, resource-access#entry-validation, child-delegation#fanout, #2096)", async () => {
    const intentWith = (limit: string) => `{"intent":${JSON.stringify(INTENT).slice(0, -1)},"requested_derivation_limit":${limit}}}`;
    const delegation = (n: string) => [
      ["max_depth", `${entry},"delegation":{"max_depth":${n}}`],
      ["max_children", `${entry},"delegation":{"max_depth":1,"children":{"max_children":${n}}}`],
      ["max_child_depth", `${entry},"delegation":{"max_depth":1,"children":{"max_child_depth":${n}}}`],
    ] as const;
    const object = (intent: string, proposal: string) => objectPayload(`"mission_intent":${intent}`, proposalClaim(proposal));
    // 2^53 reads as itself, 2^53 + 1 as 2^53, and 2^53 + 3 as 2^53 + 4: a limit above the one written.
    const UNSAFE = ["9007199254740992", "9007199254740993", "9007199254740995"];
    // Each reads as an integer: 1, 1 and 3. A member check on the parsed value alone would accept it.
    const ROUNDED = ["1.0000000000000001", "0.99999999999999999", "2.9999999999999999"];
    for (const n of [...UNSAFE, ...ROUNDED]) {
      const intentRefused = (res: Pushed, label: string) => {
        expectRefused(res, "invalid_request", label);
        expect(res.body.error_description, label).toContain("requested_derivation_limit");
      };
      intentRefused(await pushRaw(`[{${entry}}]`, intentWith(n)), `form: requested_derivation_limit ${n}`);
      intentRefused(await pushObjectText(await object(intentWith(n), entry)), `Request Object: requested_derivation_limit ${n}`);
      for (const [member, proposal] of delegation(n)) {
        const entryRefused = (res: Pushed, label: string) => {
          expectRefused(res, "invalid_authorization_details", label);
          expect(res.body.error_description, label).toContain(member);
        };
        entryRefused(await pushRaw(`[{${proposal}}]`), `form: ${member} ${n}`);
        entryRefused(await pushObjectText(await object(JSON.stringify(ENVELOPE), proposal)), `Request Object: ${member} ${n}`);
      }
    }
    // Derivation Limits: a requested_derivation_limit below 1 is refused invalid_request.
    for (const n of ["0", "-1", "0.0", "-0"]) {
      for (const [carriage, res] of [
        ["form", await pushRaw(`[{${entry}}]`, intentWith(n))],
        ["Request Object", await pushObjectText(await object(intentWith(n), entry))],
      ] as const) {
        expectRefused(res, "invalid_request", `${carriage}: requested_derivation_limit ${n}`);
        expect(res.body.error_description, `${carriage}: ${n}`).toContain("requested_derivation_limit must be an integer >= 1");
      }
    }
    // max_depth's floor is 0, so a fraction read as 0 is refused for its text alone.
    for (const n of ["1e-400", "0.4"]) {
      const [, proposal] = delegation(n)[0];
      expectRefused(await pushRaw(`[{${proposal}}]`), "invalid_authorization_details", `form: max_depth ${n}`);
      expectRefused(await pushObjectText(await object(JSON.stringify(ENVELOPE), proposal)), "invalid_authorization_details", `Request Object: max_depth ${n}`);
    }
    // Controls: an integer written with a fraction of zeros or an exponent, and the largest safe integer.
    for (const n of ["1.0", "1e0", "10E-1", "9007199254740991"]) {
      expectAccepted(await pushRaw(`[{${entry}}]`, intentWith(n)), `control: form, requested_derivation_limit ${n}`);
      expectAccepted(await pushObjectText(await object(intentWith(n), entry)), `control: Request Object, requested_derivation_limit ${n}`);
      for (const [member, proposal] of delegation(n)) {
        expectAccepted(await pushRaw(`[{${proposal}}]`), `control: form, ${member} ${n}`);
        expectAccepted(await pushObjectText(await object(JSON.stringify(ENVELOPE), proposal)), `control: Request Object, ${member} ${n}`);
      }
    }
  });

  it("refuses children.max_children and max_child_depth below 1, as Child Delegation defines each a positive integer, in the form and in a Request Object, and accepts 1 (@spec child-delegation#fanout, #2096)", async () => {
    const object = (p: string) => objectPayload(`"mission_intent":${JSON.stringify(ENVELOPE)}`, proposalClaim(p));
    for (const member of ["max_children", "max_child_depth"]) {
      const proposal = (n: string) => `${entry},"delegation":{"max_depth":1,"children":{"${member}":${n}}}`;
      for (const n of ["0", "-0", "0.0", "-1"]) {
        for (const [carriage, res] of [
          ["form", await pushRaw(`[{${proposal(n)}}]`)],
          ["Request Object", await pushObjectText(await object(proposal(n)))],
        ] as const) {
          expectRefused(res, "invalid_authorization_details", `${carriage}: ${member} ${n}`);
          expect(res.body.error_description, `${carriage}: ${member} ${n}`).toContain(`${member} must be a positive integer`);
        }
      }
      expectAccepted(await pushRaw(`[{${proposal("1")}}]`), `control: form, ${member} 1`);
      expectAccepted(await pushObjectText(await object(proposal("1"))), `control: Request Object, ${member} 1`);
    }
  });

  /** Raw JSON text holding the number `n`: as a member, in an array, in an object in an array in an object, and in an array in an array. */
  const holding = (n: string): [where: string, text: string][] => [
    ["a member", n],
    ["an array", `[1,${n}]`],
    ["an object in an array in an object", `{"a":[{"b":${n}}]}`],
    ["an array in an array", `[[0],[${n}]]`],
  ];
  /** Where `holding` puts the number, as a JSON Pointer below the member that holds the text. */
  const holdingAt: Record<string, string> = {
    "a member": "",
    "an array": "/1",
    "an object in an array in an object": "/a/0/b",
    "an array in an array": "/1/0",
  };
  /** Numbers beyond the binary64 range, which parse to an infinity. */
  const BEYOND = ["1e400", "-1e400"];
  /**
   * Finite numbers, the last five rounded on parse (beyond 2^53, more digits than binary64 holds, below the
   * smallest subnormal, and a fraction read as an integer), each accepted where no member's check applies.
   */
  const FINITE = ["1.5", "-2", "-1e300", "9007199254740993", "3.141592653589793238462643383279", "1e-400", "1.0000000000000001"];
  /** The envelope text with one evidence entry of this type whose member `n` is this raw text. */
  const evidenceEnvelope = (type: string, n: string) =>
    `{"intent":${JSON.stringify(INTENT)},"evidence":[{"type":${JSON.stringify(type)},"n":${n}}]}`;
  /** The push was refused for a number beyond the binary64 range, at this JSON Pointer when the description names one. */
  const expectBeyond = (res: Pushed, error: string, label: string, at?: string): void => {
    expectRefused(res, error, label);
    expect(res.body.error_description, label).toContain("beyond the binary64 range");
    if (at !== undefined) expect(res.body.error_description, label).toMatch(new RegExp(` at ${at.replace(/[/]/g, "\\/")}$`));
  };

  it("refuses a number beyond the binary64 range, positive or negative and at any depth, in an evidence entry of a registered type, which admits any content, and of a type no server supports, with invalid_request at Intent step 1 in the form and in a Request Object; with finite numbers each is accepted, or refused at the evidence step (@spec intent#intent-hash, intent#processing, commitments#algorithm, #2096)", async () => {
    const object = (envelope: string) => objectPayload(`"mission_intent":${envelope}`, proposalClaim(entry));
    for (const n of BEYOND) {
      for (const [where, text] of holding(n)) {
        for (const type of [PASSING_EVIDENCE, UNSUPPORTED_EVIDENCE]) {
          const label = `${type}, ${n} in ${where}`;
          const envelope = evidenceEnvelope(type, text);
          expectBeyond(await pushRaw(`[{${entry}}]`, envelope), "invalid_request", `form: ${label}`);
          expectBeyond(await pushObjectText(await object(envelope)), "invalid_request", `Request Object: ${label}`, `/mission_intent/evidence/0/n${holdingAt[where]}`);
        }
      }
    }
    // Controls: written with a finite number, the registered type's entry is accepted and the other's is refused
    // at the evidence step, its content read only there.
    const finite = [...holding("1.5"), ...FINITE.map((n): [string, string] => [`the member, ${n}`, n])];
    for (const [where, text] of finite) {
      expectAccepted(await pushRaw(`[{${entry}}]`, evidenceEnvelope(PASSING_EVIDENCE, text)), `form: registered, ${where}`);
      expectAccepted(await pushObjectText(await object(evidenceEnvelope(PASSING_EVIDENCE, text))), `Request Object: registered, ${where}`);
      expectRefused(await pushRaw(`[{${entry}}]`, evidenceEnvelope(UNSUPPORTED_EVIDENCE, text)), "invalid_mission_intent_evidence", `form: unsupported, ${where}`);
      expectRefused(await pushObjectText(await object(evidenceEnvelope(UNSUPPORTED_EVIDENCE, text))), "invalid_mission_intent_evidence", `Request Object: unsupported, ${where}`);
    }
  });

  it("refuses a number beyond the binary64 range, positive or negative and at any depth, in an entry of a deployment-defined type that admits any value there, with invalid_authorization_details in the form and in a Request Object, and accepts the entry with finite numbers (@spec commitments#authority-commitment, commitments#algorithm, #2096)", async () => {
    const envelope = JSON.stringify(withIntent({ target_resources: [RESOURCE] }));
    const parameters = (text: string) => `[{"type":${JSON.stringify(PARAMETERS_TYPE)},"resource":${JSON.stringify(RESOURCE)},"actions":["records:read"],"parameters":${text}}]`;
    const form = async (proposal: string): Promise<Pushed> =>
      postPar(
        new URLSearchParams({
          client_id: TYPES_CLIENT,
          ...(await authorizationParams()),
          mission_intent: envelope,
          mission_expires_in: "600",
          authorization_details: proposal,
          client_assertion: await clientAssertion(TYPES_ISSUER, TYPES_CLIENT, typesKey),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
        TYPES_ISSUER,
      );
    const signed = async (proposal: string): Promise<Pushed> => {
      const claims = {
        client_id: TYPES_CLIENT,
        ...(await authorizationParams()),
        mission_expires_in: 600,
        iss: TYPES_CLIENT,
        aud: TYPES_ISSUER,
        exp: Math.floor(Date.now() / 1000) + 60,
      };
      const payload = `${JSON.stringify(claims).slice(0, -1)},"mission_intent":${envelope},"authorization_details":${proposal}}`;
      const request = await new CompactSign(new TextEncoder().encode(payload))
        .setProtectedHeader({ alg: "ES256", kid: `${TYPES_CLIENT}-auth` })
        .sign(typesKey);
      return postPar(
        new URLSearchParams({
          client_id: TYPES_CLIENT,
          request,
          client_assertion: await clientAssertion(TYPES_ISSUER, TYPES_CLIENT, typesKey),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
        TYPES_ISSUER,
      );
    };
    for (const n of BEYOND) {
      for (const [where, text] of holding(n)) {
        const label = `${n} in ${where}`;
        expectBeyond(await form(parameters(text)), "invalid_authorization_details", `form: ${label}`);
        expectBeyond(await signed(parameters(text)), "invalid_authorization_details", `Request Object: ${label}`, `/authorization_details/0/parameters${holdingAt[where]}`);
      }
    }
    const finite = [...holding("1.5"), ...FINITE.map((n): [string, string] => [`the member, ${n}`, n])];
    for (const [where, text] of finite) {
      expectAccepted(await form(parameters(text)), `form: ${where}`);
      expectAccepted(await signed(parameters(text)), `Request Object: ${where}`);
    }
  });

  it("refuses a number beyond the binary64 range in the Submission envelope before one in an entry, with invalid_request, whatever their order in a Request Object's text (@spec intent#processing, commitments#authority-commitment, #2096)", async () => {
    const envelope = evidenceEnvelope(PASSING_EVIDENCE, "1e400");
    const beyondEntry = proposalClaim(`${entry},"delegation":{"max_depth":-1e400}`);
    expectBeyond(await pushRaw(`[{${entry},"delegation":{"max_depth":-1e400}}]`, envelope), "invalid_request", "form");
    for (const [label, members] of [
      ["the envelope, then an entry", [`"mission_intent":${envelope}`, beyondEntry]],
      ["an entry, then the envelope", [beyondEntry, `"mission_intent":${envelope}`]],
    ] as const) {
      expectBeyond(await pushObjectText(await objectPayload(...members)), "invalid_request", label, "/mission_intent/evidence/0/n");
    }
  });

  /** The text of a Request Object payload for the client: its claims, then each member written as given, in order. */
  const objectPayload = async (...members: string[]): Promise<string> => {
    const claims = await requestObjectClaims({ iss: CLIENT, aud: ISSUER, exp: Math.floor(Date.now() / 1000) + 60 });
    return `${JSON.stringify(claims).slice(0, -1)}${members.map((m) => `,${m}`).join("")}}`;
  };
  /** A push of a Request Object signed over exactly this payload text, with the client's registered key unless another is given. */
  const pushObjectText = async (payload: string, key: CryptoKey = agentKey): Promise<Pushed> => {
    const request = await new CompactSign(new TextEncoder().encode(payload))
      .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
      .sign(key);
    return postPar(await formBody({ request }));
  };
  /** The push was refused with this error, and its description names the repeated member's place. */
  const expectRefusedAt = (res: Pushed, error: string, at: string, label: string): void => {
    expectRefused(res, error, label);
    expect(res.body.error_description, label).toContain(`duplicate JSON member name`);
    expect(res.body.error_description, label).toMatch(new RegExp(` at ${at.replace(/[/]/g, "\\/")}$`));
  };
  const intentClaim = `"mission_intent":${JSON.stringify(ENVELOPE)}`;
  const proposalClaim = (...entries: string[]) => `"authorization_details":[${entries.map((e) => `{${e}}`).join(",")}]`;
  const intentTwice = `"mission_intent":{"intent":${JSON.stringify(INTENT)},"intent":${JSON.stringify(INTENT)}}`;
  const entryTwice = proposalClaim(`${entry},"type":"mission_resource_access"`);
  const stateTwice = [`"state":"s1"`, `"state":"s1"`];

  it("refuses a signed Request Object whose authorization_details entry repeats a member name, at the entry's top level or nested, with invalid_authorization_details and creates no request; each is accepted written once", async () => {
    for (const entries of [[entry], [`${entry},"delegation":{"max_depth":1}`], [entry, entry]]) {
      expectAccepted(await pushObjectText(await objectPayload(intentClaim, proposalClaim(...entries))), `control: ${entries.join(" | ")}`);
    }
    for (const [entries, at] of [
      [[`${entry},"type":"mission_resource_access"`], "/authorization_details/0/type"],
      [[`${entry},"delegation":{"max_depth":1,"max_depth":1}`], "/authorization_details/0/delegation/max_depth"],
      [[entry, `${entry},"actions":["payments:invoice.read"]`], "/authorization_details/1/actions"],
    ] as const) {
      expectRefusedAt(await pushObjectText(await objectPayload(intentClaim, proposalClaim(...entries))), "invalid_authorization_details", at, at);
    }
  });

  it("refuses a signed Request Object that repeats a claim, or a member inside a claim other than mission_intent and authorization_details, with invalid_request_object as an invalid Request Object", async () => {
    expectAccepted(await pushObjectText(await objectPayload(intentClaim, `"state":"s1"`, `"x_extension":{"k":1}`)), "control");
    for (const [members, at] of [
      [[intentClaim, ...stateTwice], "/state"],
      [[intentClaim, intentClaim], "/mission_intent"],
      [[intentClaim, proposalClaim(entry), proposalClaim(entry)], "/authorization_details"],
      [[intentClaim, `"x_extension":{"k":1,"k":1}`], "/x_extension/k"],
    ] as const) {
      expectRefusedAt(await pushObjectText(await objectPayload(...members)), "invalid_request_object", at, at);
    }
  });

  it("refuses a signed Request Object whose mission_intent claim repeats a member name, at the envelope's top level or nested, with invalid_request at Intent step 1", async () => {
    const goalTwice = `"mission_intent":{"intent":${JSON.stringify(INTENT).slice(0, -1)},"goal":${JSON.stringify(INTENT.goal)}}}`;
    for (const [claim, at] of [
      [intentTwice, "/mission_intent/intent"],
      [goalTwice, "/mission_intent/intent/goal"],
    ] as const) {
      expectRefusedAt(await pushObjectText(await objectPayload(claim, proposalClaim(entry))), "invalid_request", at, at);
    }
  });

  it("refuses a Request Object that repeats member names in several places by their places, whatever their order in its text: the Request Object first, then the Submission envelope, then authorization_details", async () => {
    const purposeNotUri = `"mission_intent":${JSON.stringify(withIntent({ purpose: "Quarter-end close" }))}`;
    for (const [label, members, at, error] of [
      ["the envelope, then an entry", [intentTwice, entryTwice], "/mission_intent/intent", "invalid_request"],
      ["an entry, then the envelope", [entryTwice, intentTwice], "/mission_intent/intent", "invalid_request"],
      ["a claim, then an entry", [...stateTwice, intentClaim, entryTwice], "/state", "invalid_request_object"],
      ["an entry, then a claim", [intentClaim, entryTwice, ...stateTwice], "/state", "invalid_request_object"],
      ["a claim, then the envelope", [...stateTwice, intentTwice], "/state", "invalid_request_object"],
      ["the envelope, then a claim", [intentTwice, ...stateTwice], "/state", "invalid_request_object"],
    ] as const) {
      expectRefusedAt(await pushObjectText(await objectPayload(...members)), error, at, label);
    }
    // An Intent member failing validation (step 2) also precedes a repeat in an entry (step 3).
    for (const members of [[entryTwice, purposeNotUri], [purposeNotUri, entryTwice]]) {
      const res = await pushObjectText(await objectPayload(...members));
      expectRefused(res, "invalid_request", members.join(" | "));
      expect(res.body.error_description, members.join(" | ")).not.toContain("duplicate JSON member name");
    }
  });

  it("refuses a Request Object whose signature fails with invalid_request_object, its signature error, when it also repeats a member name in an entry, in the envelope or among its claims", async () => {
    const other = (await generateKeyPair("ES256")).privateKey;
    // Control: the signature alone fails a payload without a repeat.
    expectRefused(await pushObjectText(await objectPayload(intentClaim, proposalClaim(entry)), other), "invalid_request_object", "no repeat");
    for (const [label, payload, wellSigned] of [
      ["an entry", await objectPayload(intentClaim, entryTwice), "invalid_authorization_details"],
      ["the envelope", await objectPayload(intentTwice, proposalClaim(entry)), "invalid_request"],
      ["a claim", await objectPayload(intentClaim, proposalClaim(entry), ...stateTwice), "invalid_request_object"],
    ] as const) {
      // Control: signed with the client's key, the repeat refuses it.
      expectRefused(await pushObjectText(payload), wellSigned, `${label}, signed with the client's key`);
      const res = await pushObjectText(payload, other);
      expectRefused(res, "invalid_request_object", label);
      expect(res.body.error_description, label).toBe("could not validate Request Object");
    }
  });

  it("refuses a Request Object whose signature fails with invalid_request_object, its signature error, when it also holds a number beyond the binary64 range in the envelope or in an entry (#2096)", async () => {
    const other = (await generateKeyPair("ES256")).privateKey;
    for (const [label, payload, wellSigned] of [
      [
        "the envelope",
        await objectPayload(`"mission_intent":${evidenceEnvelope(PASSING_EVIDENCE, "1e400")}`, proposalClaim(entry)),
        "invalid_request",
      ],
      ["an entry", await objectPayload(intentClaim, proposalClaim(`${entry},"delegation":{"max_depth":-1e400}`)), "invalid_authorization_details"],
    ] as const) {
      // Control: signed with the client's key, the number refuses it.
      expectBeyond(await pushObjectText(payload), wellSigned, `${label}, signed with the client's key`);
      const res = await pushObjectText(payload, other);
      expectRefused(res, "invalid_request_object", label);
      expect(res.body.error_description, label).toBe("could not validate Request Object");
    }
  });

  it("refuses a Request Object whose signature fails with invalid_request_object, its signature error, when its Intent or its lifetime would also be refused", async () => {
    const other = (await generateKeyPair("ES256")).privateKey;
    const purposeNotUri = `"mission_intent":${JSON.stringify(withIntent({ purpose: "Quarter-end close" }))}`;
    for (const [label, payload] of [
      ["an envelope that is not an object", await objectPayload(`"mission_intent":"not an object"`, proposalClaim(entry))],
      ["an Intent member failing validation", await objectPayload(purposeNotUri, proposalClaim(entry))],
      [
        "a lifetime that is not a positive integer",
        (await objectPayload(intentClaim, proposalClaim(entry))).replace(/"mission_expires_in":\d+/, `"mission_expires_in":0`),
      ],
    ] as const) {
      // Control: signed with the client's key, the content refuses it.
      expectRefused(await pushObjectText(payload), "invalid_request", `${label}, signed with the client's key`);
      const res = await pushObjectText(payload, other);
      expectRefused(res, "invalid_request_object", label);
      expect(res.body.error_description, label).toBe("could not validate Request Object");
    }
  });

  it("refuses a Request Object whose mission_expires_in is written as a fraction binary64 reads as an integer, with invalid_request, as the form refuses it; 600.0, 6e2 and 6.0E2 are accepted (@spec mission-base#requesting, #2096, D1404)", async () => {
    const payload = await objectPayload(intentClaim, proposalClaim(entry));
    expect(payload.split('"mission_expires_in":600')).toHaveLength(2);
    const lifetime = (text: string) => payload.replace('"mission_expires_in":600', `"mission_expires_in":${text}`);
    for (const text of ["600.00000000000001", "599.99999999999999"]) {
      const res = await pushObjectText(lifetime(text));
      expectRefused(res, "invalid_request", text);
      expect(res.body.error_description, text).toBe("mission_expires_in must be a positive integer");
    }
    for (const text of ["600.0", "6e2", "6.0E2"]) expectAccepted(await pushObjectText(lifetime(text)), text);
  });
});
