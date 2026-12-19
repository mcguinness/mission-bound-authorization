import type { Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { Hono } from "hono";
import { SessionStore } from "@mission/console-bff";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, legacyIssuers, TOPOLOGY } from "@mission/demo-data";
import { APPROVAL_SUBJECT_HEADER, ApprovalSessionStore, buildAuthorizationServer, MISSION_APPROVAL_SCOPE } from "@mission/authorization-server";
import { clientAssertionSigner, dpopProofFor, jarClosures, redeemMissionApproval, submitMissionApproval, type IssueOpts, type IssuedMission, type SubmittedApproval } from "../src/oauth-client.js";
import { renderApproval, resolveMissionApproval } from "../src/approval-console.js";
import { installConsoleSessionBoundary } from "../src/console-session-boundary.js";
import { loadMasPilotConfig } from "../src/mas-pilot/config.js";
import { masIssuer } from "../src/mas-pilot/mas-as.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const ISSUER = "http://localhost:14959";
/** The headless-default test's issuer. */
const CLOSED_ISSUER = "http://localhost:14960";
/** Legacy mode (#2095): this deployment's issuers, both in the reference's default configuration. */
const LEGACY_ISSUERS = `${ISSUER} ${CLOSED_ISSUER}`;
const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;
const TRUSTED = "independent-approver-identity-test";
const WEAK = "weak-approver-identity-test";
const ALICE = "alice-approver-identity-test";
const sessions = new ApprovalSessionStore();
let as: Awaited<ReturnType<typeof buildAuthorizationServer>>;
let server: Server;
let agentCredential: IssuedMission;
const defaults: IssueOpts = {
  missionIntent: JSON.stringify({ intent: { goal: "Read approved invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT } }),
  authorizationDetails: JSON.stringify([{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }]),
};
beforeAll(async () => {
  process.env.MISSION_LEGACY_ISSUERS = LEGACY_ISSUERS;
  const now = Math.floor(Date.now() / 1000);
  as = await buildAuthorizationServer({ issuer: ISSUER, allowHeadlessAdjudication: true, approvalSessions: sessions,
    serviceTokenPrincipals: {
      [TRUSTED]: { principal_id: "svc:trusted-console", scopes: [MISSION_APPROVAL_SCOPE], approver: { sub: "bob", acr: "mfa", auth_time: now } },
      [WEAK]: { principal_id: "svc:weak-console", scopes: [MISSION_APPROVAL_SCOPE], approver: { sub: "bob", acr: "password", auth_time: now - 3600 } },
      [ALICE]: { principal_id: "svc:alice-console", scopes: [MISSION_APPROVAL_SCOPE], approver: { sub: "alice", acr: "mfa", auth_time: now } },
    } });
  server = as.provider.listen(14959);
  const bootstrap = await submitMissionApproval(ISSUER, as.agentClientJwk, defaults);
  const code = await resolveMissionApproval(ISSUER, TRUSTED, bootstrap, "approve");
  agentCredential = await redeemMissionApproval(ISSUER, as.agentClientJwk, { code: code!, par: bootstrap.par });
});
afterAll(() => {
  server?.close();
  if (previousLegacyIssuers === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
  else process.env.MISSION_LEGACY_ISSUERS = previousLegacyIssuers;
});
const pending = (opts: Partial<IssueOpts> = {}) => submitMissionApproval(ISSUER, as.agentClientJwk, { ...defaults, ...opts });
const decide = (p: SubmittedApproval, body: Record<string, unknown> = { decision: "approve" }, headers: Record<string, string> = {}) => fetch(`${ISSUER}/interaction/${p.uid}/decide`, {
  method: "POST", redirect: "manual", headers: { "content-type": "application/json", cookie: jarClosures(p.jar).cookieHeader(), ...headers }, body: JSON.stringify(body),
});
/** Resolve in a trusted browser session (an Approver authenticated in this user agent) and follow to the redirect's error or code. */
async function resolveInBrowser(p: SubmittedApproval, principal: { sub: string; acr: string; auth_time: number }): Promise<URLSearchParams> {
  const { cookieHeader, storeCookies } = jarClosures(p.jar);
  const login = sessions.establish(p.uid, principal);
  const headers = { cookie: cookieHeader() + "; " + login.cookie, "x-csrf-token": login.csrf, origin: ISSUER };
  // The Approver reviews the page in this session; the approval names that rendering (#1446).
  const render_revision = await renderApproval(ISSUER, p.uid, headers);
  let res = await decide(p, { decision: "approve", render_revision }, headers);
  storeCookies(res);
  let location = res.headers.get("location");
  while (location && new URL(location, ISSUER).origin === ISSUER) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader() } });
    storeCookies(res);
    location = res.headers.get("location");
  }
  return new URL(location!).searchParams;
}
/** Follow a decision's completion to the client's redirect URI and return what the client receives. */
async function completion(p: SubmittedApproval, decided: Response): Promise<URLSearchParams> {
  const { cookieHeader, storeCookies } = jarClosures(p.jar);
  storeCookies(decided);
  let res = decided;
  let location = res.headers.get("location");
  while (location && new URL(location, ISSUER).origin === ISSUER) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader() } });
    storeCookies(res);
    location = res.headers.get("location");
  }
  return new URL(location!).searchParams;
}

describe("approval resolution establishes identity from the surface (#759, #761)", () => {
  it("enabled headless mode refuses all agent-held credentials and cookies for both approve and deny, then the independent approver succeeds", async () => {
    const p = await pending();
    const before = as.kernel.allMissions().length;
    const assertion = await (await clientAssertionSigner(ISSUER, as.agentClientJwk))();
    for (const decision of ["approve", "deny"]) {
      for (const headers of [{}, { "x-service-token": DEV_SERVICE_TOKEN }, { authorization: `Bearer ${assertion}`, "x-service-token": DEV_SERVICE_TOKEN },
        { authorization: `DPoP ${agentCredential.accessToken}`, dpop: await dpopProofFor(agentCredential.dpopKeys, `${ISSUER}/interaction/${p.uid}/decide`, "POST", agentCredential.accessToken), "x-service-token": DEV_SERVICE_TOKEN }]) {
        const r = await decide(p, { decision }, headers);
        expect(r.status).toBe(401);
      }
    }
    expect(as.kernel.allMissions()).toHaveLength(before);
    // Same real pending interaction still completes: none of the refusals finished it.
    expect(await resolveMissionApproval(ISSUER, TRUSTED, p, "approve")).toBeTruthy();
    const record = as.kernel.allMissions().at(-1)!;
    expect(record.approval_basis.consent_principal.sub).toBe("bob");
    expect(record.subject.sub).toBe("alice");
  });

  it("refuses every identity-bearing body member loudly, even with a valid approver credential", async () => {
    const p = await pending();
    const before = as.kernel.allMissions().length;
    for (const key of ["approver", "subject", "approver_acr", "approver_auth_time"]) {
      const r = await decide(p, { decision: "approve", [key]: "caller-asserted" }, { "x-service-token": TRUSTED });
      expect(r.status).toBe(400);
      expect(await r.json()).toMatchObject({ error: "invalid_request" });
    }
    expect(as.kernel.allMissions()).toHaveLength(before);
    expect(await resolveMissionApproval(ISSUER, TRUSTED, p, "approve")).toBeTruthy();
  });

  it("independent browser login requires its own session, CSRF, origin, and interaction binding", async () => {
    // A self-approval in this user agent, the one approval openid (and with it
    // a requested strength) is available to (#826).
    const p = await pending({ acrValues: "mfa", scope: "openid" });
    const other = await pending();
    // Only trusted login integration establishes this record; no HTTP route does so.
    const login = sessions.establish(p.uid, { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) });
    const headers = { cookie: jarClosures(p.jar).cookieHeader() + "; " + login.cookie, "x-csrf-token": login.csrf, origin: ISSUER };
    // The page rendered to this session (#1446): each refusal below holds even
    // for a decision naming it.
    const render_revision = await renderApproval(ISSUER, p.uid, headers);
    expect(render_revision).toBeTruthy();
    expect((await decide(p, { decision: "approve", render_revision }, { ...headers, "x-csrf-token": "wrong" })).status).toBe(401);
    expect((await decide(p, { decision: "approve", render_revision }, { ...headers, origin: "https://attacker.test" })).status).toBe(401);
    expect((await decide(other, { decision: "approve", render_revision }, { ...headers, cookie: jarClosures(other.jar).cookieHeader() + "; " + login.cookie })).status).toBe(401);
    expect((await decide(p, { decision: "approve", render_revision, approver: "alice" }, headers)).status).toBe(400);
    expect((await decide(p, { decision: "approve", render_revision }, headers)).status).toBe(303);
    expect(as.kernel.allMissions().at(-1)!.approval_basis.consent_principal.sub).toBe("bob");
  });

  it("a service token without the approval scope cannot resolve, even though it authenticates other console operations", async () => {
    const p = await pending();
    expect((await decide(p, { decision: "deny" }, { "x-service-token": DEV_SERVICE_TOKEN })).status).toBe(401);
    expect(await resolveMissionApproval(ISSUER, TRUSTED, p, "deny")).toBeUndefined();
  });

  it("requested authentication strength is checked against the surface context, including stale authentication", async () => {
    // oidc-provider accepts acr_values and max_age only with openid, which only
    // a self-approval in this user agent may request (#826): the trusted
    // browser login's recorded context is the surface context checked.
    const now = Math.floor(Date.now() / 1000);
    for (const opts of [{ acrValues: "mfa" }, { maxAge: "0" }]) {
      const p = await pending({ ...opts, scope: "openid" });
      expect((await resolveInBrowser(p, { sub: "bob", acr: "password", auth_time: now - 3600 })).get("error")).toBe("access_denied");
    }
    const p = await pending({ acrValues: "mfa", scope: "openid" });
    expect((await resolveInBrowser(p, { sub: "bob", acr: "mfa", auth_time: now })).get("code")).toBeTruthy();
  });

  it("the Subject is the approval surface's selection, authorized for the Approver, never the client's login_hint", async () => {
    // The surface's selection is still authorized: an unknown Subject, or one
    // this Approver may not approve for, refuses.
    for (const [subject, token] of [["unknown-person", TRUSTED], ["bob", ALICE]]) {
      const p = await pending();
      const decided = await decide(p, { decision: "approve" }, { "x-service-token": token!, [APPROVAL_SUBJECT_HEADER]: subject! });
      expect(decided.status).toBe(303);
      const completed = await completion(p, decided);
      expect(completed.get("error")).toBe("access_denied");
      expect(completed.get("code")).toBeNull();
    }
    // A client login_hint concerns the Approver and selects nothing: the
    // surface's selection stands.
    const hinted = await pending({ loginHint: "unknown-person" });
    expect(await resolveMissionApproval(ISSUER, TRUSTED, hinted, "approve")).toBeTruthy();
    expect(as.kernel.allMissions().at(-1)!.subject.sub).toBe("alice");
  });

  it("write-bearing distinctness and role checks run over the resolved identities", async () => {
    const p = await pending({ authorizationDetails: JSON.stringify([{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:payment.execute"], constraints: { max_amount: { amount: "100.00", currency: "USD" }, vendors: ["acme"] } }]) });
    const before = as.kernel.allMissions().length;
    const decided = await decide(p, { decision: "approve" }, { "x-service-token": TRUSTED, [APPROVAL_SUBJECT_HEADER]: "bob" });
    expect(decided.status).toBe(303);
    const completed = await completion(p, decided);
    expect(completed.get("error")).toBe("access_denied");
    expect(completed.get("error_description")).toBe("write-bearing missions require a distinct approver");
    expect(completed.get("code")).toBeNull();
    expect(as.kernel.allMissions()).toHaveLength(before);
  });

  it("headless mode defaults off and a service approver cannot bypass that default", async () => {
    const issuer = CLOSED_ISSUER;
    const closed = await buildAuthorizationServer({ issuer, serviceTokenPrincipals: { [TRUSTED]: { principal_id: "svc:trusted", scopes: [MISSION_APPROVAL_SCOPE], approver: { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) } } } });
    const listener = closed.provider.listen(14960);
    try {
      const p = await submitMissionApproval(issuer, closed.agentClientJwk, defaults);
      const r = await fetch(`${issuer}/interaction/${p.uid}/decide`, { method: "POST", headers: { "content-type": "application/json", "x-service-token": TRUSTED, cookie: jarClosures(p.jar).cookieHeader() }, body: JSON.stringify({ decision: "approve" }) });
      expect(r.status).toBe(401);
      expect(closed.kernel.allMissions()).toEqual([]);
    } finally { listener.close(); }
  });

  it("the demo console proxy rejects the agent channel while its independently authenticated session resolves a real interaction", async () => {
    const p = await pending();
    const app = new Hono();
    const session = new SessionStore().create("bob", ["operator", "approver"]);
    installConsoleSessionBoundary(app, session);
    let resolutions = 0;
    app.get("/bff/session", c => c.json({ csrf: session.csrf }));
    app.post("/bff/approver/adjudicate", async c => {
      const { decision } = await c.req.json();
      const code = await resolveMissionApproval(ISSUER, TRUSTED, p, decision);
      resolutions++;
      return c.json({ code });
    });
    const agentHeaders = { "content-type": "application/json", cookie: jarClosures(p.jar).cookieHeader(), "x-service-token": DEV_SERVICE_TOKEN, authorization: `Bearer ${await (await clientAssertionSigner(ISSUER, as.agentClientJwk))()}` };
    expect((await app.request("/bff/session", { headers: agentHeaders })).status).toBe(401);
    expect((await app.request("/console/session", { method: "POST", headers: agentHeaders })).status).toBe(401);
    for (const decision of ["approve", "deny"]) expect((await app.request("/bff/approver/adjudicate", { method: "POST", headers: agentHeaders, body: JSON.stringify({ decision }) })).status).toBe(401);
    expect(resolutions).toBe(0);
    const login = await app.request("/console/session", { method: "POST", headers: { authorization: `Bearer ${session.id}` } });
    const cookie = login.headers.get("set-cookie")!.split(";")[0]!;
    const trusted = { "content-type": "application/json", cookie, "x-csrf": session.csrf };
    expect((await app.request("/bff/approver/adjudicate", { method: "POST", headers: { ...trusted, "x-csrf": "wrong" }, body: JSON.stringify({ decision: "approve" }) })).status).toBe(403);
    expect((await app.request("/bff/approver/adjudicate", { method: "POST", headers: trusted, body: JSON.stringify({ decision: "approve" }) })).status).toBe(200);
    expect(resolutions).toBe(1);
  });
});

it("stops before PAR when the required issuer-wide profile is unavailable", async () => {
  const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({
    issuer: ISSUER, mission_supported: true, mission_record_endpoint: `${ISSUER}/missions`,
    pushed_authorization_request_endpoint: `${ISSUER}/request`, token_endpoint: `${ISSUER}/token`,
    mission_intent_supported: true, mission_commitments_supported: true, mission_approval_ceremony_supported: true,
  }));
  try {
    await expect(pending({ requireBindingProfile: true })).rejects.toThrow("Mission profile unavailable");
    expect(spy.mock.calls.map(([url]) => url)).toEqual([`${ISSUER}/.well-known/oauth-authorization-server`]);
  } finally {
    spy.mockRestore();
  }
});

it("stops before PAR where the issuer advertises the profile without Mission Intent, or without Mission Authority Derivation for a request that omits authorization_details, and pushes otherwise (@spec intent#metadata, derivation#metadata)", async () => {
  const base = {
    issuer: ISSUER, mission_supported: true, mission_record_endpoint: `${ISSUER}/missions`,
    pushed_authorization_request_endpoint: `${ISSUER}/request`, token_endpoint: `${ISSUER}/token`,
    mission_binding_profile_supported: true, mission_intent_supported: true,
  };
  const cases: [label: string, metadata: Record<string, unknown>, opts: Partial<IssueOpts>, outcome: string][] = [
    ["no Intent member", { ...base, mission_intent_supported: undefined }, {}, "Mission Intent unsupported"],
    ["no Derivation member, no proposal", base, { authorizationDetails: undefined }, "Mission Authority Derivation unsupported"],
    ["no Derivation member, a proposal", base, {}, "PAR failed"],
    ["both members, no proposal", { ...base, mission_derivation_supported: true }, { authorizationDetails: undefined }, "PAR failed"],
  ];
  for (const [label, metadata, opts, outcome] of cases) {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json(metadata));
    try {
      await expect(pending({ requireBindingProfile: true, ...opts }), label).rejects.toThrow(outcome);
      const pushed = outcome === "PAR failed" ? [`${ISSUER}/request`] : [];
      expect(spy.mock.calls.map(([url]) => url), label).toEqual([`${ISSUER}/.well-known/oauth-authorization-server`, ...pushed]);
    } finally {
      spy.mockRestore();
    }
  }
});

it("in its default mode, verifies Mission Intent support before PAR at every issuer, and skips that check only for an issuer the deployment configures as legacy that advertises none of the Mission members the client reads (@spec intent#metadata, mission-base#metadata, #2095, D1415)", async () => {
  const base = {
    issuer: ISSUER, mission_supported: true, mission_record_endpoint: `${ISSUER}/missions`,
    pushed_authorization_request_endpoint: `${ISSUER}/request`, token_endpoint: `${ISSUER}/token`,
  };
  // The legacy setting in force for each case: unset leaves topology.json's
  // list, which does not name ISSUER.
  const cases: [label: string, legacy: string | undefined, metadata: Record<string, unknown>, outcome: string, opts?: Partial<IssueOpts>][] = [
    ["the base without Intent, no legacy setting", undefined, base, "Mission Intent unsupported"],
    ["the base with Intent, no legacy setting", undefined, { ...base, mission_intent_supported: true }, "PAR failed"],
    ["no base member, no legacy setting", undefined, { issuer: ISSUER }, "Mission Intent unsupported"],
    ["no base member, a legacy setting for another issuer", "http://localhost:14961", { issuer: ISSUER }, "Mission Intent unsupported"],
    ["no base member, a legacy setting for this issuer", ISSUER, { issuer: ISSUER }, "PAR failed"],
    ["the base without Intent, a legacy setting for this issuer", ISSUER, base, "Mission Intent unsupported"],
    // Mission Intent required, so no base member: the issuer declares
    // Missions, so legacy mode does not apply, and a request without a
    // proposal still needs Mission Authority Derivation.
    ["the Intent member alone, a legacy setting for this issuer, no proposal", ISSUER, { ...base, mission_supported: undefined, mission_intent_supported: true }, "Mission Authority Derivation unsupported", { authorizationDetails: undefined }],
  ];
  for (const [label, legacy, metadata, outcome, opts = {}] of cases) {
    if (legacy === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
    else process.env.MISSION_LEGACY_ISSUERS = legacy;
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json(metadata));
    try {
      await expect(pending(opts), label).rejects.toThrow(outcome);
      const pushed = outcome === "PAR failed" ? [`${ISSUER}/request`] : [];
      expect(spy.mock.calls.map(([url]) => url), label).toEqual([`${ISSUER}/.well-known/oauth-authorization-server`, ...pushed]);
    } finally {
      spy.mockRestore();
      process.env.MISSION_LEGACY_ISSUERS = LEGACY_ISSUERS;
    }
  }
});

it("the shipped deployment configuration names as legacy issuers exactly the shared demo's authorization server and the MAS pilot's MAS (@spec intent#metadata, #2095)", () => {
  // No MISSION_LEGACY_ISSUERS: the list topology.json ships.
  expect(legacyIssuers({})).toEqual(new Set([`http://localhost:${TOPOLOGY.ports.as}`, masIssuer(loadMasPilotConfig())]));
});

it("checks signed PAR confirmations before use and attempts to revoke both credentials on downgrade", async () => {
  for (const change of [undefined, "mission_id", "mission_subject", "mission_intent_hash", "mission_expires_at", "account"]) {
    const request = await pending({ signedRequest: true, lifetimeSeconds: 300 });
    const code = await resolveMissionApproval(ISSUER, TRUSTED, request, "approve");
    const send = globalThis.fetch;
    const cleanup: string[] = [];
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      const response = await send(url, init);
      if (url === `${ISSUER}/token/revocation`) {
        cleanup.push((init?.body as URLSearchParams).get("token_type_hint")!);
      }
      if (url !== `${ISSUER}/token` || response.status !== 200 || !change || change === "account") return response;
      const body = await response.json();
      delete body[change];
      return Response.json(body);
    });
    try {
      const redemption = redeemMissionApproval(ISSUER, as.agentClientJwk, {
        code: code!, par: request.par, expectedAccount: change === "account" ? "unexpected" : "alice",
      });
      if (change) {
        await expect(redemption).rejects.toThrow("Unconfirmed Mission response");
        expect(cleanup).toEqual(["refresh_token", "access_token"]);
      } else {
        expect((await redemption).accessToken).toBeTruthy();
        expect(cleanup).toEqual([]);
      }
    } finally {
      spy.mockRestore();
    }
  }
});
