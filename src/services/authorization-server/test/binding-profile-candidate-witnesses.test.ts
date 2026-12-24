/**
 * @spec binding-profile#choices (#2095): witnesses for the OAuth Binding
 * Profile's choices on the candidate configuration, the Mission Record
 * configuration with an empty capability set and no headless adjudication.
 * Bob approves for Alice in his browser approval session; the session is the
 * one the trusted login records.
 *
 * A Mission request without `mission_intent` is refused `invalid_request` and
 * creates nothing. A client registered Mission-governed cannot push
 * `authorization_details` without `mission_intent` or without
 * `mission_expires_in`. The Mission Record carries the Intent, Approval
 * Ceremony and Commitments facts with their values. A change to the
 * Intent's `goal`, `task_bounds` or `target_resources` after the approval
 * page rendered creates no Mission until Bob approves the changed request.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { authorityHash, intentHash, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE, TOPOLOGY } from "@mission/demo-data";
import { importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const PAYMENTS = CANONICAL_RESOURCE;
const LEDGER = TOPOLOGY.resources.saas;
const CLIENT = "ap-agent";
/** Registered with `mission_governed: true`. */
const GOVERNED = "governed-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "binding-profile-candidate-witnesses-verifier-0123456789";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const INTENT_EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SESSIONS = new ApprovalSessionStore();
/** The candidate: no optional capability. */
const NO_CAPABILITIES = new Set<ProviderCapability>();
const READ = [
  { type: "mission_resource_access", resource: PAYMENTS, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
];
const INTENT = {
  goal: "Read Acme invoices",
  task_bounds: ["only vendor ACME"],
  target_resources: [PAYMENTS],
  expires_at: INTENT_EXPIRES_AT,
};

type Json = Record<string, unknown>;
type Reply = { status: number; body: Json };

let as: BuiltAs;
let server: Server;
let issuer = "";
const signers = new Map<string, { key: CryptoKey; kid: string }>();

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    capabilities: NO_CAPABILITIES,
    approvalSessions: SESSIONS,
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
  });
  server.on("request", as.provider.callback());
  signers.set(CLIENT, { key: (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey, kid: "ap-agent-auth" });
  signers.set(GOVERNED, { key: (await importJWK(as.governedClientJwk as never, "ES256")) as CryptoKey, kid: "governed-agent-auth" });
});

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

const assertion = (client: string) => {
  const signer = signers.get(client) as { key: CryptoKey; kid: string };
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: signer.kid })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(signer.key);
};

/** A pushed authorization request as `client` with `params` beside the client and PKCE parameters. */
async function push(client: string, params: Record<string, string>): Promise<Reply> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const res = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: client,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      ...params,
      client_assertion: await assertion(client),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

const envelope = (intent: Json = INTENT) => JSON.stringify({ intent });

/** A Mission request: the Intent, a lifetime and the proposal, for the payments resource. */
const missionRequest = (intent: Json = INTENT): Record<string, string> => ({
  resource: PAYMENTS,
  mission_expires_in: "3600",
  mission_intent: envelope(intent),
  authorization_details: JSON.stringify(READ),
});

type Interaction = { uid: string; jar: Map<string, string>; headers: Record<string, string>; authTime: number };

const cookieOf = (jar: Map<string, string>) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
const keep = (jar: Map<string, string>, res: Response) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
};

/** Redeem the request_uri at the authorization endpoint and open Bob's approval session for Alice. */
async function interact(requestUri: string): Promise<Interaction> {
  const jar = new Map<string, string>();
  const res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, { redirect: "manual" });
  keep(jar, res);
  const location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const authTime = Math.floor(Date.now() / 1000);
  const session = browserApprovalHeaders(SESSIONS, uid, { sub: "bob", acr: "mfa", auth_time: authTime, subject: "alice" }, cookieOf(jar));
  return { uid, jar, headers: { ...session, "content-type": "application/json" }, authTime };
}

/** Bob's approval naming `revision`: the decision's reply, the resume followed once it answers 303. */
async function decide(at: Interaction, revision: string): Promise<{ status: number; body: string }> {
  let res = await fetch(`${issuer}/interaction/${at.uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: at.headers,
    body: JSON.stringify({ decision: "approve", render_revision: revision }),
  });
  const status = res.status;
  const body = await res.clone().text();
  if (status !== 303) return { status, body };
  keep(at.jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(at.jar) } });
    keep(at.jar, res);
    location = res.headers.get("location") ?? "";
  }
  expect(new URL(location).searchParams.get("code")).toBeTruthy();
  return { status, body };
}

const missionCount = () => as.kernel.allMissions().length;

/** A refused push: invalid_request, no request_uri, and nothing a later step could redeem. */
function expectRefusedPush(reply: Reply): void {
  expect(reply.status, JSON.stringify(reply.body)).toBe(400);
  expect(reply.body.error).toBe("invalid_request");
  expect(reply.body).not.toHaveProperty("request_uri");
}

describe("the Binding Profile's choices on the candidate configuration (@spec binding-profile#choices, #2095)", () => {
  it("refuses with invalid_request a Mission request that carries mission_expires_in without mission_intent, with or without authorization_details, issuing no request_uri and creating no Mission, where the same request with mission_intent creates one (@spec binding-profile#choices, #2095)", async () => {
    const before = missionCount();
    expectRefusedPush(await push(CLIENT, { resource: PAYMENTS, mission_expires_in: "3600", authorization_details: JSON.stringify(READ) }));
    expectRefusedPush(await push(CLIENT, { resource: PAYMENTS, mission_expires_in: "3600" }));
    expect(missionCount()).toBe(before);
    // The same request with mission_intent is accepted and its approval creates one Mission.
    const accepted = await push(CLIENT, missionRequest());
    expect(accepted.status, JSON.stringify(accepted.body)).toBe(201);
    const at = await interact(String(accepted.body.request_uri));
    expect((await decide(at, await renderedRevision(issuer, at.uid, at.headers))).status).toBe(303);
    expect(missionCount()).toBe(before + 1);
  });

  it("refuses with invalid_request, issuing no request_uri, a push from a Mission-governed client carrying authorization_details without mission_intent or without mission_expires_in, where the same pushes from a client not so registered, or with both members, are accepted (@spec binding-profile#choices, #2095)", async () => {
    const before = missionCount();
    const details = JSON.stringify(READ);
    // No mission_intent and no mission_expires_in: only the governed registration refuses it.
    expectRefusedPush(await push(GOVERNED, { resource: PAYMENTS, authorization_details: details }));
    const ordinary = await push(CLIENT, { resource: PAYMENTS, authorization_details: details });
    expect(ordinary.status, JSON.stringify(ordinary.body)).toBe(201);
    // No mission_intent, with mission_expires_in.
    expectRefusedPush(await push(GOVERNED, { resource: PAYMENTS, authorization_details: details, mission_expires_in: "3600" }));
    // No mission_expires_in, with mission_intent.
    expectRefusedPush(await push(GOVERNED, { resource: PAYMENTS, authorization_details: details, mission_intent: envelope() }));
    // Both members.
    const mission = await push(GOVERNED, missionRequest());
    expect(mission.status, JSON.stringify(mission.body)).toBe(201);
    expect(missionCount()).toBe(before);
  });

  it("records on the Mission, from the approval, intent and intent_hash, approver, subject, authority_source and approver_authentication, and authority_hash and approval_event_id, each with the value the request and the approval establish (@spec binding-profile#choices, #2095)", async () => {
    const pushed = await push(CLIENT, missionRequest());
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    const at = await interact(String(pushed.body.request_uri));
    expect((await decide(at, await renderedRevision(issuer, at.uid, at.headers))).status).toBe(303);
    const record = as.kernel.findByApprovalEvent(`apev_${at.uid}`);
    expect(record?.state).toBe("active");
    const subject = { iss: issuer, sub: "alice" };
    // Mission Intent.
    expect(record?.intent).toStrictEqual(INTENT);
    expect(record?.intent_hash).toBe(intentHash(issuer, INTENT as unknown as JsonValue));
    // Mission Approval Ceremony.
    expect(record?.approver).toStrictEqual({ iss: issuer, sub: "bob" });
    expect(record?.subject).toStrictEqual(subject);
    expect(record?.authority_source).toStrictEqual(as.kernel.resolveAuthoritySource({ clientId: CLIENT, subject }).provenance);
    expect(record?.approver_authentication).toStrictEqual({ acr: "mfa", auth_time: at.authTime });
    // Mission Commitments.
    expect(record?.authority_hash).toBe(authorityHash(issuer, record?.authority_set as unknown as JsonValue[]));
    expect(record?.approval_event_id).toBe(`apev_${at.uid}`);
  });

  it("refuses the decision, creating no Mission, when the Intent's goal, task_bounds or target_resources changed after the approval page rendered, and creates the Mission with the changed Intent once Bob approves it rendered again (@spec binding-profile#choices, #2095)", async () => {
    const changes: Array<[string, Json]> = [
      ["goal", { ...INTENT, goal: "Pay every Acme invoice" }],
      ["task_bounds", { ...INTENT, task_bounds: ["only vendor ACME", "at most 10 invoices"] }],
      ["target_resources", { ...INTENT, target_resources: [PAYMENTS, LEDGER] }],
    ];
    for (const [member, changed] of changes) {
      const pushed = await push(CLIENT, missionRequest());
      expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
      const at = await interact(String(pushed.body.request_uri));
      const shown = await renderedRevision(issuer, at.uid, at.headers);
      // The stored request's Intent changes after the page rendered it.
      const interaction = await as.provider.Interaction.find(at.uid);
      expect(interaction, member).toBeDefined();
      (interaction?.params as Json).mission_intent = envelope(changed);
      await interaction?.save(Math.max(1, (interaction.exp ?? 0) - Math.floor(Date.now() / 1000)));
      const before = missionCount();
      const refused = await decide(at, shown);
      expect(refused.status, `${member}: ${refused.body}`).toBe(409);
      expect(JSON.parse(refused.body), member).toMatchObject({ error: "approval_context_changed", changed: ["intent_hash"] });
      expect(as.kernel.findByApprovalEvent(`apev_${at.uid}`), member).toBeUndefined();
      expect(missionCount(), member).toBe(before);
      // Bob reviews the changed request and approves it.
      const approved = await decide(at, await renderedRevision(issuer, at.uid, at.headers));
      expect(approved.status, `${member}: ${approved.body}`).toBe(303);
      expect(as.kernel.findByApprovalEvent(`apev_${at.uid}`)?.intent, member).toStrictEqual(changed);
    }
  });
});
