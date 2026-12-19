/**
 * @spec mission-intent#approval (#2095): the approval page presents the
 * Intent's `target_resources` with the authority, as the limit on the
 * resources the authority can name, and the Intent's `goal` and
 * `task_bounds` beside the authority as text the client supplied: inert,
 * in their own element, attributed to the client, in the `goal_lang`
 * language, and never presented as a bound a party enforces. Each client
 * string is isolated, and a bidirectional control in it is shown as its code
 * point instead of applied. Confusable characters are not mitigated.
 *
 * The Mission Record configuration with the issuance-only capability set.
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { type Server } from "node:http";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const OPERATOR_SECRET = crypto.randomUUID();
const PORT = 14964;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const OTHER_RESOURCE = (DERIVATION_POLICY.ceiling.find((c) => c.resource !== RESOURCE) as { resource: string }).resource;
const SESSIONS = new ApprovalSessionStore();
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);

/** U+202E RIGHT-TO-LEFT OVERRIDE. */
const RLO = "\u202E";
const GOAL = `<b>Reconcile</b> <script>alert(1)</script> the Q3 invoices ${RLO}fdp.exe`;
const BOUNDS = ["<i>only vendor ACME</i>", '<img src="x" onerror="alert(2)"> at most 10 invoices'];
const INTENT = {
  goal: GOAL,
  goal_lang: "fr-CA",
  target_resources: [RESOURCE, OTHER_RESOURCE],
  task_bounds: BOUNDS,
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];

const escape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
/** The approval page rendered for the Intent above. */
let html: string;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE, OTHER_RESOURCE] }],
      operators: [{ id: "stop", secret: OPERATOR_SECRET, owners: [CLIENT] }],
    },
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    capabilities: ISSUANCE_ONLY,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  const pushed = await pushCarrying({ intent: INTENT }, READ);
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  html = (await approve(String(pushed.body.request_uri))).html;
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

async function pkceChallenge(): Promise<string> {
  const verifier = "intent-approval-presentation-verifier-0123456789-0123456789";
  return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
}

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

/** A Request Object signed with the client's registered key, carrying these claims. */
async function signedRequestObject(claims: Record<string, unknown>): Promise<string> {
  return new SignJWT({
    client_id: CLIENT,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    code_challenge: await pkceChallenge(),
    code_challenge_method: "S256",
    login_hint: "alice",
    mission_expires_in: 600,
    ...claims,
  })
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("1m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

/** A push whose Request Object carries this mission_intent claim and this proposal. */
async function pushCarrying(missionIntent: unknown, proposal: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      request: await signedRequestObject({ mission_intent: missionIntent, authorization_details: proposal }),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/**
 * Redeem the request_uri, render the approval and approve it; returns the
 * Mission Record, the authorization code the redirect carries and the page.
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
  const record = as.kernel.findByApprovalEvent(`apev_${uid}`);
  expect(record).toBeDefined();
  return { record, code: new URL(location).searchParams.get("code"), html };
}

/** The first match of this pattern's group in the page, or "" when the page has none. */
const part = (pattern: RegExp, group = 1): string => pattern.exec(html)?.[group] ?? "";
/** The derived authority: the block under the page's Derived authority heading. */
const authority = () => part(/<h2>Derived authority \(what approval grants\)<\/h2><pre>([\s\S]*?)<\/pre>/);
/** The target resources element. */
const ceiling = () => part(/<section class="intent-target-resources">([\s\S]*?)<\/section>/);
/** The element holding the text the client supplied. */
const clientText = () => part(/<section class="intent-client-text">([\s\S]*?)<\/section>/);
/** The goal element's attributes and content. */
const goalElement = () => /<p class="intent-goal"([^>]*)>([\s\S]*?)<\/p>/.exec(clientText());
/** The task_bounds element's attributes and content. */
const boundsElement = () => /<ul class="intent-task-bounds"([^>]*)>([\s\S]*?)<\/ul>/.exec(clientText());

describe("the approval page presents the Intent with the authority on the Mission Record configuration (@spec mission-intent#approval, #2095)", () => {
  it("presents each target_resources value in its own element directly after the derived authority, labelled as the limit on the resources the authority can name, and outside the client's text", () => {
    expect(authority()).toContain(RESOURCE);
    expect(html).toMatch(
      /<h2>Derived authority \(what approval grants\)<\/h2><pre>[^<]*<\/pre>\n<section class="intent-target-resources"><h3>Target resources \(the Intent's limit on the resources this authority can name\)<\/h3>/,
    );
    for (const target of INTENT.target_resources) {
      expect(ceiling()).toContain(`<li><code>${escape(target)}</code></li>`);
      expect(clientText()).not.toContain(target);
    }
  });

  it("renders goal and task_bounds as escaped text inside the client's element, and the page carries none of their markup", () => {
    const goal = goalElement();
    expect(goal?.[2]).toContain(escape("<b>Reconcile</b> <script>alert(1)</script> the Q3 invoices "));
    const bounds = boundsElement();
    for (const b of BOUNDS) expect(bounds?.[2]).toContain(`<li dir="auto">${escape(b)}</li>`);
    for (const raw of ["<b>", "<script", "<i>", "<img"]) expect(html).not.toContain(raw);
  });

  it("attributes the client's element to the client as this authorization server identifies it", () => {
    expect(
      clientText().startsWith(
        `<h2>Intent (task context, untrusted)</h2><p class="supplied-by">Supplied by the client <code class="supplied-by-client">${CLIENT}</code>, as this authorization server identifies it; it grants no authority.</p>`,
      ),
      clientText(),
    ).toBe(true);
    expect(clientText().indexOf("supplied-by")).toBeLessThan(clientText().indexOf('class="intent-goal"'));
  });

  it("labels task_bounds as the client's description that no party enforces, and presents no task_bounds value as part of the authority or the target resources", () => {
    expect(clientText()).toContain(
      `<h3>Task bounds (the client's description of limits on the task; no party enforces them)</h3>\n<ul class="intent-task-bounds"`,
    );
    for (const b of BOUNDS) {
      for (const shown of [b, escape(b), "only vendor ACME", "at most 10 invoices"]) {
        expect(authority()).not.toContain(shown);
        expect(ceiling()).not.toContain(shown);
      }
    }
  });

  it("renders goal and task_bounds in the goal_lang language", () => {
    expect(goalElement()?.[1]).toContain(' lang="fr-CA"');
    expect(boundsElement()?.[1]).toContain(' lang="fr-CA"');
  });

  it("isolates each client string and shows a direction-override character as its code point instead of applying it", () => {
    expect(html).not.toContain(RLO);
    expect(goalElement()?.[1]).toContain(' dir="auto"');
    expect(goalElement()?.[2]).toContain('<span class="bidi-control">[U+202E]</span>fdp.exe');
  });
});
