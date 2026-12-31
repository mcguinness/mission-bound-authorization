/**
 * @spec mission-base#approval (#2095): approval with no person at the
 * decision "records what decided: the authenticated party, or a named
 * policy". A headless approval service decides for the Approver its
 * registration names. The Mission Record names that Approver and the
 * Subject the service selected; the kernel keeps, with the Mission and in
 * its creation transaction, the channel the decision was made on and the
 * approval service whose authenticated request made it
 * (`kernel.approvalDecisionProvenance`). That is no member of the record:
 * neither the record GET, the access token, the token response nor the
 * introspection response carries it. It outlives the approval interaction's
 * outcome, which the sweep erases once the interaction's lifetime ends, and
 * a restart on the same kernel file. A browser decision records the
 * interactive channel and names no service. An assembly that accepts a
 * headless approval service refuses direct approval recording, whose record
 * asserts a human decision.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DERIVATION_POLICY, INTROSPECTION_PRINCIPALS, type IntrospectionPrincipal } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { setStorage } from "oidc-provider/lib/adapters/memory_adapter.js";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";

const PORT = 15994;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);
const PKCE_VERIFIER = "headless-decision-provenance-verifier-0123456789-01234567";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** The approval service's registered principal identifier (approval-fixture.ts). */
const SERVICE = Object.values(TEST_APPROVAL_PRINCIPALS)[0]?.principal_id as string;
const RS_PAYMENTS = INTROSPECTION_PRINCIPALS.find((p) => p.principal_id === "rs-payments") as IntrospectionPrincipal;
const INTENT = {
  goal: "Reconcile the Q4 invoices",
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];
/** No sweep runs on its own here: the test runs it when the interaction's lifetime has ended. */
const NO_SWEEP = { every: () => ({}), clear: () => {} };

const root = mkdtempSync(join(tmpdir(), "headless-decision-provenance-"));

let as: BuiltAs | undefined;
let server: Server | undefined;
let agentKey: CryptoKey;

async function boot(file: string): Promise<BuiltAs> {
  const built = await buildAuthorizationServer({
    issuer: ISSUER,
    capabilities: ISSUANCE_ONLY,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    kernelStore: { file },
    expirySweep: { timers: NO_SWEEP },
  });
  server = built.provider.listen(PORT);
  await new Promise<void>((r) => (server as Server).once("listening", () => r()));
  agentKey = (await importJWK(built.agentClientJwk as never, "ES256")) as CryptoKey;
  as = built;
  return built;
}

async function shutdown(): Promise<void> {
  if (!as || !server) return;
  const closing = server;
  closing.closeAllConnections();
  await new Promise<void>((r) => closing.close(() => r()));
  as.suspensionScheduler?.stop();
  as.kernel.close();
  as = undefined;
  server = undefined;
}

afterEach(async () => {
  await shutdown();
  setStorage(new Map());
});

afterAll(async () => {
  await shutdown();
  rmSync(root, { recursive: true, force: true });
  controlledClock.restore();
});

const clientAssertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);

async function push(): Promise<string> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER))).toString("base64url");
  const request = await new SignJWT({
    client_id: CLIENT,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    mission_expires_in: 600,
    mission_intent: { intent: INTENT },
    authorization_details: READ,
  })
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("1m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
  const res = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT, request, client_assertion: await clientAssertion(), client_assertion_type: JWT_BEARER }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return String(body.request_uri);
}

/**
 * Open a pushed request and decide it, on the page rendered to the deciding
 * party: the registered approval service for Bob, selecting Alice
 * (`headless`), or Bob logged in on the browser approval surface. Returns
 * the approval event, the Mission and the authorization code.
 */
async function approve(by: "headless" | "browser"): Promise<{ apev: string; missionId: string; code: string }> {
  const jar = new Map<string, string>();
  const cookieHeader = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: await push() })}`, { redirect: "manual" });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  expect(uid).toBeTruthy();
  const decider =
    by === "headless"
      ? { cookie: cookieHeader(), ...trustedApprovalHeaders("bob", { approver_acr: "mfa" }, "alice") }
      : browserApprovalHeaders(SESSIONS, uid, { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 10, subject: "alice" }, cookieHeader());
  const headers = { ...decider, "content-type": "application/json" };
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision: await renderedRevision(ISSUER, uid, headers) }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code");
  expect(code).toBeTruthy();
  const apev = `apev_${uid}`;
  const missionId = (as as BuiltAs).kernel.findByApprovalEvent(apev)?.id as string;
  expect(missionId).toBeTruthy();
  return { apev, missionId, code: code as string };
}

async function redeem(code: string): Promise<{ status: number; body: Record<string, unknown> }> {
  const keys = await generateKeyPair("ES256", { extractable: true });
  const jwk = await exportJWK(keys.publicKey);
  const htu = `${ISSUER}/token`;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(keys.privateKey),
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: PKCE_VERIFIER,
        resource: RESOURCE,
        client_assertion: await clientAssertion(),
        client_assertion_type: JWT_BEARER,
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** The Mission Record endpoint's GET representation, read under the client's `mission:read` token. */
async function recordView(missionId: string): Promise<Record<string, unknown>> {
  const records = `${ISSUER}/missions`;
  const issued = await fetch(`${ISSUER}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: records,
      scope: "mission:read",
      client_assertion: await clientAssertion(),
      client_assertion_type: JWT_BEARER,
    }),
  });
  const token = (await issued.json()) as Record<string, unknown>;
  expect(issued.status, JSON.stringify(token)).toBe(200);
  const res = await fetch(`${records}/${missionId}`, { headers: { authorization: `Bearer ${String(token.access_token)}` } });
  const view = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(view)).toBe(200);
  return view;
}

async function introspect(accessToken: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${ISSUER}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${RS_PAYMENTS.principal_id}:${RS_PAYMENTS.secret}`).toString("base64")}`,
    },
    body: new URLSearchParams({ token: accessToken }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body.active, JSON.stringify(body)).toBe(true);
  return body;
}

describe("what decided a headless approval is kept with the Mission, apart from its record (@spec mission-base#approval, #2095)", () => {
  it("a headless decision records the service channel and the approval service that made it, while the record names the Approver and the Subject; neither the record GET, the token, the token response nor introspection carries the service; the sweep past the interaction's lifetime erases the outcome's channel but not this, and a restart on the same kernel file keeps it", async () => {
    const file = join(root, "headless.db");
    let built = await boot(file);
    expect(SERVICE).toBeTruthy();
    const { apev, missionId, code } = await approve("headless");
    const record = built.kernel.get(missionId);
    expect(record?.approver).toEqual({ iss: ISSUER, sub: "bob" });
    expect(record?.subject).toEqual({ iss: ISSUER, sub: "alice" });
    const kept = { approval_event_id: apev, channel: "service", service: SERVICE, decided_at: record?.created_at };
    expect(built.kernel.approvalDecisionProvenance(missionId)).toEqual(kept);
    expect(JSON.stringify(record)).not.toContain(SERVICE);

    const view = await recordView(missionId);
    expect(view).toMatchObject({ id: missionId });
    expect(JSON.stringify(view)).not.toContain(SERVICE);
    const redeemed = await redeem(code);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(JSON.stringify(redeemed.body)).not.toContain(SERVICE);
    const accessToken = String(redeemed.body.access_token);
    expect(decodeJwt(accessToken).mission).toMatchObject({ id: missionId });
    expect(JSON.stringify(decodeJwt(accessToken))).not.toContain(SERVICE);
    expect(JSON.stringify(await introspect(accessToken))).not.toContain(SERVICE);

    // The interaction's lifetime ends: the sweep erases its recorded outcome, channel included.
    const outcome = built.kernel.approvalOutcome(apev);
    expect(outcome).toMatchObject({ channel: "service" });
    controlledClock.advance(Date.parse(outcome?.expiresAt as string) - Date.now() + 1_000);
    built.kernel.sweepExpired();
    expect(built.kernel.approvalOutcome(apev)).toBeUndefined();
    expect(built.kernel.approvalDecisionProvenance(missionId)).toEqual(kept);

    await shutdown();
    setStorage(new Map());
    built = await boot(file);
    expect(built.kernel.approvalDecisionProvenance(missionId)).toEqual(kept);
    expect(built.kernel.get(missionId)?.approver).toEqual({ iss: ISSUER, sub: "bob" });
  });

  it("a browser decision records the interactive channel and names no approval service", async () => {
    const built = await boot(join(root, "browser.db"));
    const { apev, missionId } = await approve("browser");
    expect(built.kernel.approvalDecisionProvenance(missionId)).toEqual({
      approval_event_id: apev,
      channel: "interactive",
      decided_at: built.kernel.get(missionId)?.created_at,
    });
  });

  it("an assembly that accepts a headless approval service refuses direct approval recording at construction, whose record asserts a human decision", async () => {
    await expect(
      buildAuthorizationServer({
        issuer: "http://localhost:15995",
        allowHeadlessAdjudication: true,
        directApprovalRecording: true,
        serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
      }),
    ).rejects.toThrow(/directApprovalRecording cannot be combined with allowHeadlessAdjudication/);
  });
});
