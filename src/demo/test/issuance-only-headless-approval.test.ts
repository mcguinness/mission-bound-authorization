/**
 * Headless approval on the issuance-only launcher (#2095), the trusted
 * approval input `src/docs/issuance-only-deployment.md` documents: an
 * approval service authenticated by a registered service token decides for
 * the Approver its registration names. The launcher keeps base eligibility
 * and withholds the Approval Ceremony member. These tests pin what stands in
 * for the ceremony's human presentation and authentication, and whom the
 * Mission Record names as the decision maker:
 *
 * - presentation: the service fetches the approval page and decides that
 *   rendering; a decision naming no rendering, or a revision it was not
 *   shown, approves nothing;
 * - authentication: the record carries the registration's `acr` and
 *   `auth_time` (the launcher's start), the same for every decision, not an
 *   authentication at the decision;
 * - decision maker: the record names the registered Approver and the
 *   Subject the service selected; the kernel keeps, with the Mission and
 *   apart from the record, the `service` channel and the approval service
 *   whose authenticated request decided (`approvalDecisionProvenance`), so
 *   the service's identity appears in no record member.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { APPROVAL_SUBJECT_HEADER } from "@mission/authorization-server";
import { type CryptoKey, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { renderApproval } from "../src/approval-console.js";
import { type IssuanceOnlyDeployment, PLAIN_RS_AUDIENCE, startIssuanceOnly } from "../src/issuance-only.js";

type Json = Record<string, unknown>;

const AS_PORT = 15992;
const RS_PORT = 15993;
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "issuance-only-headless-approval-verifier-0123456789-0123456789";
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const READ = [{ type: "mission_resource_access", resource: PLAIN_RS_AUDIENCE, actions: ["reports:report.read"] }];

let deployment: IssuanceOnlyDeployment;
let asUrl: string;
let agentKey: CryptoKey;
/** The launcher's start, in seconds: its approval service's registration is made within it. */
let bootStart: number;
let bootEnd: number;

beforeAll(async () => {
  bootStart = Math.floor(Date.now() / 1000);
  deployment = await startIssuanceOnly({ introspection: false, asPort: AS_PORT, rsPort: RS_PORT });
  bootEnd = Math.floor(Date.now() / 1000);
  asUrl = deployment.credentials.asUrl;
  agentKey = (await importJWK(deployment.as.agentClientJwk as JWK, "ES256")) as CryptoKey;
});

afterAll(async () => {
  await deployment?.close();
  controlledClock.restore();
});

const clientAssertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience(asUrl)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);

/** The published request (PAR, then the front channel): a pending approval interaction and its cookies. */
async function pending(): Promise<{ uid: string; cookies: Map<string, string> }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const intent = { goal: "Read the quarterly reports", target_resources: [PLAIN_RS_AUDIENCE], expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString() };
  const par = await fetch(`${asUrl}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: PLAIN_RS_AUDIENCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_expires_in: "86400",
      mission_intent: JSON.stringify({ intent }),
      authorization_details: JSON.stringify(READ),
      client_assertion: await clientAssertion(),
      client_assertion_type: ASSERTION_TYPE,
    }).toString(),
  });
  const pushed = (await par.json()) as Json;
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  const cookies = new Map<string, string>();
  const res = await fetch(`${asUrl}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: String(pushed.request_uri) })}`, { redirect: "manual" });
  keep(cookies, res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  expect(uid).toBeTruthy();
  return { uid, cookies };
}

function keep(cookies: Map<string, string>, res: Response) {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

/** The approval service's identity: its registered service token, and the Subject it selects (#826). */
function service(p: { cookies: Map<string, string> }): Record<string, string> {
  return {
    cookie: [...p.cookies].map(([k, v]) => `${k}=${v}`).join("; "),
    "x-service-token": deployment.credentials.approverServiceToken,
    [APPROVAL_SUBJECT_HEADER]: "alice",
  };
}

const decide = (uid: string, headers: Record<string, string>, body: Json) =>
  fetch(`${asUrl}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });

/**
 * The service approves `render_revision`, by default a rendering it fetches
 * now, and the client receives a code. Returns the approval event.
 */
async function approve(p: { uid: string; cookies: Map<string, string> }, render_revision?: string): Promise<string> {
  const revision = render_revision ?? (await renderApproval(asUrl, p.uid, service(p)));
  expect(revision).toBeTruthy();
  let res = await decide(p.uid, service(p), { decision: "approve", render_revision: revision });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(p.cookies, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(asUrl)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: service(p).cookie as string } });
    keep(p.cookies, res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code");
  expect(code).toBeTruthy();
  return `apev_${p.uid}`;
}

describe("headless approval on the issuance-only launcher: what stands in for presentation and authentication, and whom the record names (#2095)", () => {
  it("the approval service stands in for presentation: having fetched the page, a decision naming no rendering, or a revision it was not shown, approves nothing (409 rendering_required), and its decision naming the rendering it fetched approves", async () => {
    const p = await pending();
    const fetched = await renderApproval(asUrl, p.uid, service(p));
    expect(fetched).toBeTruthy();
    for (const body of [{ decision: "approve" }, { decision: "approve", render_revision: `${fetched}-other` }]) {
      const refused = await decide(p.uid, service(p), body);
      expect(refused.status, JSON.stringify(body)).toBe(409);
      expect(((await refused.json()) as Json).error).toBe("rendering_required");
    }
    expect(deployment.as.kernel.findByApprovalEvent(`apev_${p.uid}`)).toBeUndefined();
    expect(deployment.as.kernel.findByApprovalEvent(await approve(p, fetched))).toBeDefined();
  });

  it("the record names the registered Approver, the Subject the service selected and the registration's authentication: a decision ten minutes later records the same acr and auth_time, the launcher's start; the service channel and the approval service that decided are kept with the Mission, apart from the record", async () => {
    const first = await approve(await pending());
    controlledClock.advance(10 * 60_000);
    const second = await approve(await pending());
    const approver = { iss: asUrl, sub: "bob" };
    const subject = { iss: asUrl, sub: "alice" };
    const authentications = [];
    for (const apev of [first, second]) {
      const record = deployment.as.kernel.findByApprovalEvent(apev) as unknown as Json;
      expect(record.approver).toEqual(approver);
      expect(record.subject).toEqual(subject);
      expect(record.approval_basis).toMatchObject({ type: "direct", consent_principal: approver, activation_actor: approver });
      // The launcher records no Approval Governance Record: the basis names no adjudication.
      expect(record.approval_basis).not.toHaveProperty("adjudication");
      expect(JSON.stringify(record)).not.toContain("svc:approver-console");
      expect(deployment.as.kernel.approvalOutcome(apev)).toMatchObject({ decision: "approve", channel: "service", approver, subject, clientId: "ap-agent" });
      expect(deployment.as.kernel.approvalDecisionProvenance(String(record.id))).toEqual({
        approval_event_id: apev,
        channel: "service",
        service: "svc:approver-console",
        decided_at: record.created_at,
      });
      authentications.push({ authentication: record.approver_authentication, decidedAt: Math.floor(Date.parse(String(record.created_at)) / 1000) });
    }
    const [one, two] = authentications as [{ authentication: { acr: string; auth_time: number }; decidedAt: number }, { authentication: { acr: string; auth_time: number }; decidedAt: number }];
    expect(one.authentication).toEqual({ acr: "mfa", auth_time: expect.any(Number) });
    expect(one.authentication.auth_time).toBeGreaterThanOrEqual(bootStart);
    expect(one.authentication.auth_time).toBeLessThanOrEqual(bootEnd);
    expect(two.authentication).toEqual(one.authentication);
    expect(two.decidedAt - two.authentication.auth_time).toBeGreaterThanOrEqual(600);
  });
});
