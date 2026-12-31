/**
 * @spec approval-ceremony#presentation (#2095): the approval page shows the
 * Mission's expiry as the Approved expiry, and the client's requested ceiling
 * beside it where it is later (the Intent's `expires_at` as the Requested
 * deadline, a `mission_expires_in` lifetime as the Requested lifetime), as
 * the client's request and never as the enforced bound. It distinguishes the
 * entries the client requested (a proposal, or the `scope` values of a
 * request with none) from the narrowing this authorization server applied,
 * and it presents no bound as enforced that no party enforces.
 *
 * The Mission Record configuration with the issuance-only capability set,
 * under a deployment maximum Mission lifetime of one hour. The file runs on a
 * controlled clock (D1091), and the authorization server's own clock, which
 * establishes every effective expiry, is held at one instant.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { type Server } from "node:http";
import { DERIVATION_POLICY, TRUSTED_TOOL_CATALOGS } from "@mission/demo-data";
import { importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { floorApprovalHeaders, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const OPERATOR_SECRET = crypto.randomUUID();
const PORT = 14991;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
/** The `scope`-only reports API: its ceiling entry carries no constraints. */
const REPORTS = (DERIVATION_POLICY.ceiling.find((c) => c.actions.includes("reports:report.read")) as { resource: string }).resource;
const SESSIONS = new ApprovalSessionStore();
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);
/** This deployment's maximum Mission lifetime. */
const MAX_LIFETIME_S = 3600;
const DAY_MS = 24 * 60 * 60 * 1000;

const PER_ACTION_LIMIT_NOTICE =
  "These limits apply to each action. This approval does not impose a total spending cap across the Mission.";
const NARROWING_NOTICE =
  "This authorization server narrowed the client's request. Approval grants the derived authority above, not the authority the client requested.";
const SUPPLIED_BY = `<p class="supplied-by">Supplied by the client <code class="supplied-by-client">${CLIENT}</code>, as this authorization server identifies it; it grants no authority.</p>`;
const REQUESTED_BY = `<p class="requested-by">Requested by the client <code class="requested-by-client">${CLIENT}</code>, as this authorization server identifies it. No party enforces this request; the Approved expiry is the bound this authorization server enforces.</p>`;

/** A payments entry the ceiling narrows: one vendor dropped, and the payment action's limit lowered to 500.00. */
const NARROWED = [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read", "payments:payment.execute"],
    constraints: { max_amount: { amount: "900.00", currency: "USD" }, vendors: ["acme", "globex"] },
  },
];
/** A payments entry the ceiling grants as requested. */
const UNNARROWED = [
  { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
];

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
/** The instant the authorization server's clock is held at. */
let T0: number;
const iso = (ms: number) => new Date(ms).toISOString();

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE, REPORTS] }],
      operators: [{ id: "stop", secret: OPERATOR_SECRET, owners: [CLIENT] }],
    },
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    capabilities: ISSUANCE_ONLY,
    derivationPolicy: { ...DERIVATION_POLICY, max_mission_lifetime_s: MAX_LIFETIME_S },
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  T0 = Math.floor(Date.now() / 1000) * 1000;
  vi.spyOn(as.kernel as unknown as { now: () => Date }, "now").mockImplementation(() => new Date(T0));
});

afterAll(() => {
  vi.restoreAllMocks();
  server?.close();
  controlledClock.restore();
});

async function pkceChallenge(): Promise<string> {
  const verifier = "approval-ceremony-presentation-verifier-0123456789-0123456789";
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
    code_challenge: await pkceChallenge(),
    code_challenge_method: "S256",
    login_hint: "alice",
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

/** Push a Request Object carrying these claims, and render the approval page for it. */
async function renderFor(claims: Record<string, unknown>): Promise<string> {
  const pushed = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      request: await signedRequestObject(claims),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const body = (await pushed.json()) as Record<string, unknown>;
  expect(pushed.status, JSON.stringify(body)).toBe(201);
  const cookies = new Map<string, string>();
  const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: String(body.request_uri) })}`, {
    redirect: "manual",
  });
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
  const location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const cookie = [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const page = await fetch(`${ISSUER}/interaction/${uid}`, { headers: { cookie: floorApprovalHeaders(SESSIONS, uid, cookie).cookie as string } });
  const html = await page.text();
  expect(page.status, html.slice(0, 400)).toBe(200);
  return html;
}

/** A payments request with this Intent expiry, lifetime and proposal. */
function paymentsRequest(args: { expiresAt: string; lifetimeS: number; proposal?: unknown[]; intent?: Record<string, unknown> }) {
  return {
    resource: RESOURCE,
    mission_expires_in: args.lifetimeS,
    mission_intent: {
      intent: { goal: "Reconcile the Q3 invoices", target_resources: [RESOURCE], expires_at: args.expiresAt, ...args.intent },
    },
    authorization_details: args.proposal ?? UNNARROWED,
  };
}

/** The first match of this pattern's group in the page, or "" when it has none. */
const part = (html: string, pattern: RegExp, group = 1): string => pattern.exec(html)?.[group] ?? "";
/** The Approved expiry's instant. */
const approvedExpiry = (html: string) => part(html, /<p>Approved expiry: <time class="mission-expires-at" datetime="([^"]*)">\1<\/time><\/p>/);
/** The element holding the client's requested ceiling. */
const requestedExpiry = (html: string) => part(html, /<div class="requested-expiry">([\s\S]*?)<\/div>/);
/** The Requested deadline's instant. */
const requestedDeadline = (html: string) => part(requestedExpiry(html), /<p>Requested deadline: <time class="requested-deadline" datetime="([^"]*)">\1<\/time><\/p>/);
/** The Requested lifetime, in seconds. */
const requestedLifetime = (html: string) => part(requestedExpiry(html), /<p>Requested lifetime: <data class="requested-lifetime" value="(\d+)">\1 seconds<\/data><\/p>/);
/** The Mission expiry section, from its heading to the next one. */
const expirySection = (html: string) => (html.split("<h2>Mission expiry (when the approved authority ends)</h2>")[1] ?? "").split("<h2>")[0] as string;
/** The submitted proposal's block. */
const proposed = (html: string) => part(html, /<h2>Proposed authority \(submitted, untrusted\)<\/h2>([\s\S]*?)<\/pre>/);
/** The derived authority's block. */
const derived = (html: string) => part(html, /<h2>Derived authority \(what approval grants\)<\/h2><pre>([\s\S]*?)<\/pre>/);
/** The derived authority's entries. */
const derivedEntries = (html: string) =>
  JSON.parse(derived(html).replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&")) as Array<{
    actions: string[];
    constraints?: { max_amount?: unknown; vendors?: string[] };
  }>;
/** The narrowing statement, where the page carries one. */
const narrowing = (html: string) => part(html, /<p class="narrowing-notice">([\s\S]*?)<\/p>/);

describe("the approval page shows the Approved expiry and the client's later requested ceiling on the Mission Record configuration (@spec approval-ceremony#presentation, #2095)", () => {
  it("shows an Intent expires_at later than the deployment's maximum lifetime as the Requested deadline beside the Approved expiry, attributed to the client", async () => {
    const deadline = iso(T0 + 2 * DAY_MS);
    const html = await renderFor(paymentsRequest({ expiresAt: deadline, lifetimeS: MAX_LIFETIME_S }));
    expect(approvedExpiry(html)).toBe(iso(T0 + MAX_LIFETIME_S * 1000));
    expect(requestedDeadline(html)).toBe(deadline);
    expect(requestedExpiry(html).startsWith(REQUESTED_BY), requestedExpiry(html)).toBe(true);
    expect(expirySection(html)).toContain(`<div class="requested-expiry">${REQUESTED_BY}`);
    // The lifetime requested equals the Approved expiry: not shown.
    expect(html).not.toContain("requested-lifetime");
  });

  it("shows no Requested deadline when the Intent's expires_at equals the Approved expiry", async () => {
    const deadline = iso(T0 + MAX_LIFETIME_S * 1000);
    const html = await renderFor(paymentsRequest({ expiresAt: deadline, lifetimeS: MAX_LIFETIME_S }));
    expect(approvedExpiry(html)).toBe(deadline);
    expect(html).not.toContain("requested-deadline");
    expect(html).not.toContain("requested-expiry");
    expect(html).not.toContain("Requested deadline");
  });

  it("shows a mission_expires_in longer than the deployment's maximum lifetime as the Requested lifetime in seconds", async () => {
    const html = await renderFor(paymentsRequest({ expiresAt: iso(T0 + 2 * DAY_MS), lifetimeS: 2 * MAX_LIFETIME_S }));
    expect(approvedExpiry(html)).toBe(iso(T0 + MAX_LIFETIME_S * 1000));
    expect(requestedLifetime(html)).toBe(String(2 * MAX_LIFETIME_S));
    expect(requestedExpiry(html).startsWith(REQUESTED_BY)).toBe(true);
  });

  it("shows no Requested lifetime for a mission_expires_in shorter than the deployment's maximum lifetime, which sets the Approved expiry", async () => {
    const html = await renderFor(paymentsRequest({ expiresAt: iso(T0 + 2 * DAY_MS), lifetimeS: MAX_LIFETIME_S / 2 }));
    expect(approvedExpiry(html)).toBe(iso(T0 + (MAX_LIFETIME_S / 2) * 1000));
    expect(html).not.toContain("requested-lifetime");
    expect(html).not.toContain("Requested lifetime");
  });
});

describe("the approval page distinguishes the client's request from the narrowing this authorization server applied on the Mission Record configuration (@spec approval-ceremony#presentation, #2095)", () => {
  it("shows the proposal as submitted, the narrower derived authority and the statement that this authorization server narrowed the request", async () => {
    const html = await renderFor(paymentsRequest({ expiresAt: iso(T0 + 2 * DAY_MS), lifetimeS: MAX_LIFETIME_S, proposal: NARROWED }));
    expect(proposed(html).startsWith(SUPPLIED_BY)).toBe(true);
    expect(proposed(html)).toContain("900.00");
    expect(proposed(html)).toContain("globex");
    expect(derived(html)).toContain("500.00");
    expect(derived(html)).not.toContain("globex");
    expect(narrowing(html)).toBe(NARROWING_NOTICE);
    // The statement follows the derived authority and its target resources, outside the client's proposal.
    expect(html.indexOf('class="narrowing-notice"')).toBeGreaterThan(html.indexOf('<section class="intent-target-resources">'));
    expect(proposed(html)).not.toContain("narrowing-notice");
  });

  it("shows no narrowing statement when the derived authority grants the proposal as requested", async () => {
    const html = await renderFor(paymentsRequest({ expiresAt: iso(T0 + 2 * DAY_MS), lifetimeS: MAX_LIFETIME_S, proposal: UNNARROWED }));
    expect(proposed(html)).toContain("payments:invoice.read");
    expect(derived(html)).toContain("payments:invoice.read");
    expect(html).not.toContain("narrowing-notice");
  });

  it("shows the scope values of a request with no proposal as the client's request, attributed to it, and no narrowing statement when the derived authority grants them", async () => {
    const html = await renderFor({
      resource: REPORTS,
      scope: "reports.read",
      mission_expires_in: MAX_LIFETIME_S,
      mission_intent: { intent: { goal: "Summarize the Q3 reports", target_resources: [REPORTS], expires_at: iso(T0 + 2 * DAY_MS) } },
    });
    expect(html).toContain(`<h2>Requested scope (submitted, untrusted)</h2>${SUPPLIED_BY}<ul class="requested-scope"><li><code>reports.read</code></li></ul>`);
    expect(html).not.toContain("Proposed authority");
    expect(derived(html)).toContain("reports:report.read");
    expect(html).not.toContain("narrowing-notice");
  });
});

describe("the approval page presents no bound as enforced that no party enforces on the Mission Record configuration (@spec approval-ceremony#presentation, #2095)", () => {
  const BOUNDS = ["only vendor ACME", "at most 10 invoices"];
  let html: string;
  beforeAll(async () => {
    html = await renderFor(
      paymentsRequest({
        expiresAt: iso(T0 + 2 * DAY_MS),
        lifetimeS: 2 * MAX_LIFETIME_S,
        proposal: NARROWED,
        intent: { task_bounds: BOUNDS, requested_derivation_limit: 3 },
      }),
    );
  });

  it("presents each bound a party enforces as a limit: the Approved expiry, the target resources, the derived limit, the per-action limit, the derivation limit and the child limits", () => {
    expect(approvedExpiry(html)).toBe(iso(T0 + MAX_LIFETIME_S * 1000));
    expect(html).toContain(
      `<section class="intent-target-resources"><h3>Target resources (the Intent's limit on the resources this authority can name)</h3>\n<ul><li><code>${RESOURCE}</code></li></ul></section>`,
    );
    expect(derived(html)).toContain('"amount": "500.00"');
    expect(html).toContain(`<p class="per-action-limits">${PER_ACTION_LIMIT_NOTICE}</p>`);
    expect(html).toContain('<li>Derivation limit (established): at most 3 token derivations from this Mission.</li>');
    expect(html).toContain("<li>Concurrent children: at most 5 concurrently non-terminal child Missions");
  });

  // The payments resource server refuses a call to a tool whose served
  // definition changed after approval (capability_drift,
  // services/mcp-payments/test/capability-binding.test.ts); its catalog is the
  // one the trusted catalogs serve, so it is the only resource a binding names.
  it("states that a later change to a bound tool is refused only for tools of the payments resource, the one resource the trusted catalogs serve, whose resource server refuses a changed tool", () => {
    const bindings = html.match(/<li class="capability-binding"[\s\S]*?<\/li>/g) ?? [];
    expect(bindings.length).toBeGreaterThan(0);
    expect(TRUSTED_TOOL_CATALOGS.map((c) => new URL(c.source_uri).origin)).toEqual([new URL(RESOURCE).origin]);
    for (const binding of bindings) {
      expect(binding).toContain(` on <code>${RESOURCE}</code> invokes the tool `);
      expect(binding).toContain(`<p class="binding-drift">A later change to this tool's definition is refused.</p>`);
    }
    expect(html.match(/class="binding-drift"/g)?.length).toBe(bindings.length);
  });

  it("labels the requested deadline and lifetime as the client's request that no party enforces, apart from the Approved expiry", () => {
    const requested = requestedExpiry(html);
    expect(requested.startsWith(REQUESTED_BY), requested).toBe(true);
    expect(requestedDeadline(html)).toBe(iso(T0 + 2 * DAY_MS));
    expect(requestedLifetime(html)).toBe(String(2 * MAX_LIFETIME_S));
    expect(requested).not.toContain("mission-expires-at");
    expect(expirySection(html).indexOf("mission-expires-at")).toBeLessThan(expirySection(html).indexOf("requested-expiry"));
  });

  it("labels task_bounds as the client's description that no party enforces, inside the element attributed to the client", () => {
    const clientText = part(html, /<section class="intent-client-text">([\s\S]*?)<\/section>/);
    expect(clientText.startsWith(`<h2>Intent (task context, untrusted)</h2>${SUPPLIED_BY}`), clientText).toBe(true);
    expect(clientText).toContain(
      `<h3>Task bounds (the client's description of limits on the task; no party enforces them)</h3>\n<ul class="intent-task-bounds">`,
    );
    for (const b of BOUNDS) {
      expect(clientText).toContain(`<li dir="auto">${b}</li>`);
      expect(derived(html)).not.toContain(b);
      expect(expirySection(html)).not.toContain(b);
    }
  });

  it("shows the Intent's expires_at and requested_derivation_limit only as members the client submitted, inside the element attributed to the client", () => {
    const clientText = part(html, /<section class="intent-client-text">([\s\S]*?)<\/section>/);
    const others = part(clientText, /<h3>Other Intent members \(as submitted\)<\/h3><pre class="intent-other-members">([\s\S]*?)<\/pre>/);
    expect(others).toContain(`"expires_at": "${iso(T0 + 2 * DAY_MS)}"`);
    expect(others).toContain('"requested_derivation_limit": 3');
    expect(html.split('"requested_derivation_limit"').length).toBe(2);
  });

  it("labels the proposal as the client's submission and its limits never as the derived authority's", () => {
    expect(proposed(html).startsWith(SUPPLIED_BY)).toBe(true);
    expect(proposed(html)).toContain('"amount": "900.00"');
    const payment = derivedEntries(html).find((e) => e.actions.includes("payments:payment.execute"));
    expect(payment?.constraints?.max_amount).toEqual({ amount: "500.00", currency: "USD" });
    expect(narrowing(html)).toBe(NARROWING_NOTICE);
  });
});
