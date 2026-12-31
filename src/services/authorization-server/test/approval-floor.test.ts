/**
 * @spec mission#approval-authentication (#826, D425) — the published
 * approval-authentication floor at the approval decision, over HTTP: the
 * complete derived Authority Set is classified through the AS-owned policy
 * (config/approval-floor.json), and high-risk authority needs a browser
 * Approver whose achieved `acr` the floor accepts inside its age bound. An
 * absent or weaker client request never relaxes it. A refusal is
 * `access_denied` with no Mission, Grant, code or Subject session.
 *
 * The shipped high-risk actions (payment execution, remittance) are all
 * write-bearing, so they need a distinct Approver (D37), and a delegated
 * request cannot carry `acr_values` (D305): the floor/request conjunction
 * cannot arise on shipped authority. It is exercised on a second AS whose
 * floor policy classifies `payments:invoice.read` as high-risk, so a
 * self-approval with `openid` can carry a request.
 */
import { type Server } from "node:http";
import {
  APPROVAL_FLOOR,
  type ApprovalFloorPolicy,
  AUTHORITY_SOURCES,
  DERIVATION_POLICY,
  loadApprovalFloor,
} from "@mission/demo-data";
import { TOOL_ACTIONS } from "@mission/mcp-payments";
import { importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, recheckApprovalGovernanceRecord } from "../src/index.js";
import { assembledCeilingOffer } from "../src/kernel/progressive.js";
import { carriesConsumptionBound, evaluateApprovalFloor } from "../src/kernel/approval-floor.js";
import type { AuthorityEntry, MissionRecord } from "../src/kernel/types.js";
import { RENDER_REVISION_HEADER } from "../src/adapters/approval-render-revision.js";
import { browserApprovalHeaders, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14791;
const OVERRIDE_PORT = 14792;
const PROGRESSIVE_PORT = 14793;
const ISSUER = `http://localhost:${PORT}`;
const OVERRIDE_ISSUER = `http://localhost:${OVERRIDE_PORT}`;
const PROGRESSIVE_ISSUER = `http://localhost:${PROGRESSIVE_PORT}`;
const RECORDING_PORT = 14788;
const RECORDING_ISSUER = `http://localhost:${RECORDING_PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const PAYMENTS = DERIVATION_POLICY.ceiling[0].resource as string;
const VERIFIER = "approval-floor-verifier-0123456789-0123456789-0123";
const FLOOR = APPROVAL_FLOOR.floors[0];
const MAX_AGE = FLOOR?.max_authentication_age_seconds as number;

const READ: AuthorityEntry[] = [
  { type: "mission_resource_access", resource: PAYMENTS, actions: ["payments:invoice.read"] },
];
const REMIT: AuthorityEntry[] = [
  {
    type: "mission_resource_access",
    resource: PAYMENTS,
    actions: ["payments:invoice.read", "payments:remittance.send"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];
/** A low-risk entry first, the high-risk entry second. */
const MIXED: AuthorityEntry[] = [
  { type: "mission_resource_access", resource: PAYMENTS, actions: ["payments:invoice.read"] },
  {
    type: "mission_resource_access",
    resource: PAYMENTS,
    actions: ["payments:remittance.send"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

/**
 * The override AS's policy: the shipped floor, but `payments:invoice.read`
 * is high-risk and `payments:vendor.read` is unclassified. The high-risk
 * floor also applies to a consequential read, so the invoice read stays a
 * read, which its Subject may approve for herself, and the boot seed Bob
 * consents for himself stays read-only (D37, D1498).
 */
const OVERRIDE_POLICY: ApprovalFloorPolicy = {
  ...APPROVAL_FLOOR,
  floors: APPROVAL_FLOOR.floors.map((f) => (f.id === "high-risk-authority" ? { ...f, applies_to: [...f.applies_to, "consequential_read"] } : f)),
  classification: APPROVAL_FLOOR.classification.map((c) => {
    if (c.resource !== PAYMENTS) return c;
    const actions: Record<string, (typeof c.actions)[string]> = { ...c.actions };
    delete actions["payments:vendor.read"];
    return { ...c, actions };
  }),
};

/**
 * The Progressive AS's deployment (#1255): a drawdown mapping that agrees
 * with the shipped floor, and a drawdown policy the Approver can consent.
 */
const PROGRESSIVE_DEPLOYMENT = {
  progressive: {
    chainRateBound: { maxDrawdowns: 2, windowSeconds: 3600 },
    actionClasses: {
      "payments:invoice.read": "consequential_read",
      "payments:payment.execute": "irreversible_action",
      "payments:remittance.send": "external_commitment",
    },
    // The approval surface offers the payments ceiling under drawdown-std; a
    // decision may consent only exactly what the page rendered (#1017).
    ceilingOffer: () => CEILING_CONSENT,
  },
  activationPolicies: {
    "drawdown-std": {
      version: "1",
      content_type: "application/json",
      content: JSON.stringify({ max_added_actions: 1, ceiling_review_cadence_s: 2_592_000 }),
    },
  },
} satisfies Pick<Parameters<typeof buildAuthorizationServer>[0], "progressive" | "activationPolicies">;

/** The payments ceiling as the derivation policy states it: it admits payment execution and remittance. */
const PAYMENTS_CEILING = DERIVATION_POLICY.ceiling.filter((e) => e.resource === PAYMENTS) as unknown as AuthorityEntry[];
const CEILING_CONSENT = {
  authority_ceiling: PAYMENTS_CEILING,
  drawdown_policy: { id: "drawdown-std", version: "1" },
};

type Server2 = { as: BuiltAs; server: Server; sessions: ApprovalSessionStore; key: CryptoKey; issuer: string };
let shipped: Server2;
let override: Server2;
let progressive: Server2;
let recording: Server2;

async function start(
  issuer: string,
  port: number,
  approvalFloor?: ApprovalFloorPolicy,
  deployment: Partial<Parameters<typeof buildAuthorizationServer>[0]> = {},
): Promise<Server2> {
  const sessions = new ApprovalSessionStore();
  const as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: sessions,
    ...(approvalFloor ? { approvalFloor } : {}),
    ...deployment,
  });
  const server = as.provider.listen(port);
  const key = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  return { as, server, sessions, key, issuer };
}

beforeAll(async () => {
  shipped = await start(ISSUER, PORT);
  override = await start(OVERRIDE_ISSUER, OVERRIDE_PORT, OVERRIDE_POLICY);
  progressive = await start(PROGRESSIVE_ISSUER, PROGRESSIVE_PORT, undefined, PROGRESSIVE_DEPLOYMENT);
  // Direct approval recording asserts a human decision, so its deployment
  // accepts no headless approval service (#2095); its cases are browser approvals.
  recording = await start(RECORDING_ISSUER, RECORDING_PORT, undefined, { directApprovalRecording: true, allowHeadlessAdjudication: false });
});

afterAll(() => {
  shipped?.server.close();
  override?.server.close();
  progressive?.server.close();
  recording?.server.close();
});

afterEach(() => {
  vi.restoreAllMocks();
});

type Jar = Map<string, string>;
const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
const keep = (jar: Jar, res: Response) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
};

type Approval =
  | { browser: { sub: string; acr: string; auth_time?: number; subject?: string } }
  | { headless: { sub: string; acr: string; subject: string | null } };

/**
 * One authorization in its own user agent: PAR, the approval, the resume,
 * and the redirect's code or error. Counts the Missions and provider Grants
 * the attempt created.
 */
async function authorize(
  s: Server2,
  args: {
    authority?: AuthorityEntry[];
    scope?: string;
    extra?: Record<string, string>;
    approval: Approval;
    /** The ceiling members the decision consents (#1255). */
    ceiling?: Record<string, unknown>;
    /** Runs between the rendering and the decision. */
    beforeDecide?: () => void;
  },
): Promise<{ code?: string; error?: string; description?: string; jar: Jar; missions: number; grants: number; rendered: { status: number; html: string } }> {
  const jar: Jar = new Map();
  const missionsBefore = s.as.kernel.allMissions().length;
  let grants = 0;
  const onGrant = () => {
    grants += 1;
  };
  s.as.provider.on("grant.saved", onGrant);
  try {
    const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
    const assertion = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setAudience(s.issuer)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(s.key);
    const par = await fetch(`${s.issuer}/request`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "ap-agent",
        response_type: "code",
        redirect_uri: REDIRECT_URI,
        resource: PAYMENTS,
        code_challenge: challenge,
        code_challenge_method: "S256",
        ...(args.scope ? { scope: args.scope } : {}),
        ...(args.extra ?? {}),
        mission_intent: JSON.stringify({
          intent: { goal: "Pay Acme invoices", target_resources: [PAYMENTS], expires_at: FIXTURE_EXPIRES_AT },
        }),
        authorization_details: JSON.stringify(args.authority ?? READ),
        client_assertion: assertion,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    expect(par.status, await par.clone().text()).toBe(201);
    const { request_uri } = (await par.json()) as { request_uri: string };
    let res = await fetch(`${s.issuer}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri })}`, {
      redirect: "manual",
    });
    keep(jar, res);
    let location = res.headers.get("location") ?? "";
    const uid = location.split("/interaction/")[1] as string;
    const headers =
      "browser" in args.approval
        ? browserApprovalHeaders(s.sessions, uid, args.approval.browser, cookieOf(jar))
        : {
            ...trustedApprovalHeaders(args.approval.headless.sub, { approver_acr: args.approval.headless.acr }, args.approval.headless.subject),
            cookie: cookieOf(jar),
          };
    // The Approver reviews the page in this session, which retains the ceiling
    // it offers (#1017); the decision names that rendering (#1446). A login the
    // floor refuses is asked to sign in again and shown nothing (#1802): its
    // decision then names no rendering, and the decision's own floor refuses it.
    const { "x-csrf-token": _csrf, ...viewing } = headers as Record<string, string>;
    const page = await fetch(`${s.issuer}/interaction/${uid}`, { headers: viewing });
    const rendered = { status: page.status, html: await page.text() };
    const render_revision = page.headers.get(RENDER_REVISION_HEADER) ?? undefined;
    args.beforeDecide?.();
    res = await fetch(`${s.issuer}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers: { ...headers, "content-type": "application/json" },
      // The decision posts the ceiling as the page rendered it: assembled from
      // the assembly's configuration (#249, D875).
      body: JSON.stringify({
        decision: "approve",
        ...(render_revision ? { render_revision } : {}),
        ...((args.ceiling && (assembledCeilingOffer(args.ceiling as never, s.as.kernel.resourceContracts()) as Record<string, unknown> | undefined)) ??
          args.ceiling ??
          {}),
      }),
    });
    expect(res.status, await res.clone().text()).toBe(303);
    keep(jar, res);
    location = res.headers.get("location") ?? "";
    while (location.startsWith(s.issuer)) {
      res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
      keep(jar, res);
      location = res.headers.get("location") ?? "";
    }
    const q = new URL(location).searchParams;
    return {
      jar,
      rendered,
      missions: s.as.kernel.allMissions().length - missionsBefore,
      grants,
      ...(q.get("code") ? { code: q.get("code") as string } : {}),
      ...(q.get("error") ? { error: q.get("error") as string } : {}),
      ...(q.get("error_description") ? { description: q.get("error_description") as string } : {}),
    };
  } finally {
    s.as.provider.off("grant.saved", onGrant);
  }
}

/** The provider session this user agent holds, if any. */
async function sessionAccount(s: Server2, jar: Jar): Promise<string | undefined> {
  const id = jar.get("_session");
  if (!id) return undefined;
  return ((await s.as.provider.Session.find(id)) as { accountId?: string } | undefined)?.accountId;
}

/** A refusal left nothing behind: no Mission, no Grant, no code, no Subject session. */
async function expectRefusedClean(s: Server2, r: Awaited<ReturnType<typeof authorize>>): Promise<void> {
  expect(r.error).toBe("access_denied");
  expect(r.code).toBeUndefined();
  expect(r.missions).toBe(0);
  expect(r.grants).toBe(0);
  expect(await sessionAccount(s, r.jar)).not.toBe("alice");
}

/**
 * @spec mission#approval-preparation (step 1, #1802): the floor or the
 * requested strength refused the login before anything rendered. The page
 * asked it to sign in again, carried nothing of the request and minted no
 * revision, so the decision that followed named none and was refused by the
 * decision's own check.
 */
function expectStepUp(r: Awaited<ReturnType<typeof authorize>>): void {
  expect(r.rendered.status).toBe(401);
  expect(r.rendered.html).toContain('data-error="insufficient_user_authentication"');
  expect(r.rendered.html).not.toContain("Pay Acme invoices");
  expect(r.rendered.html).not.toContain("payments:");
}

const now = () => Math.floor(Date.now() / 1000);

describe("the published approval-authentication floor at the approval decision (@spec mission#approval-authentication, #826, D425)", () => {
  it("admits high-risk authority from a browser Approver whose achieved acr the floor accepts, inside its age bound", async () => {
    const r = await authorize(shipped, { authority: REMIT, approval: { browser: { sub: "bob", acr: "mfa", subject: "alice" } } });
    expect(r.code, r.description).toBeTruthy();
    expect(r.missions).toBe(1);
    const created = shipped.as.kernel.allMissions().at(-1);
    expect(created?.authority_set.flatMap((e) => e.actions)).toContain("payments:remittance.send");
  });

  it("refuses high-risk authority, with no client request, from a browser Approver whose achieved acr the floor does not accept: no Mission, Grant, code or Subject session", async () => {
    const r = await authorize(shipped, { authority: REMIT, approval: { browser: { sub: "bob", acr: "password", subject: "alice" } } });
    expectStepUp(r);
    await expectRefusedClean(shipped, r);
    expect(r.description).toMatch(/high-risk-authority floor/);
  });

  it("refuses high-risk authority approved headlessly, even when the approval service's registration claims mfa", async () => {
    const r = await authorize(shipped, { authority: REMIT, approval: { headless: { sub: "bob", acr: "mfa", subject: "alice" } } });
    // A headless rendering does not pass a browser-only floor its registration claims to meet (#1802).
    expectStepUp(r);
    await expectRefusedClean(shipped, r);
    expect(r.description).toMatch(/browser approval surface/);
  });

  it("the age bound: an Approver authenticated exactly max_authentication_age_seconds ago satisfies it, one second older does not", async () => {
    const t = now();
    vi.spyOn(shipped.as.kernel, "nowDate").mockReturnValue(new Date(t * 1000));
    const atBound = await authorize(shipped, {
      authority: REMIT,
      approval: { browser: { sub: "bob", acr: "mfa", auth_time: t - MAX_AGE, subject: "alice" } },
    });
    expect(atBound.code, atBound.description).toBeTruthy();
    const older = await authorize(shipped, {
      authority: REMIT,
      approval: { browser: { sub: "bob", acr: "mfa", auth_time: t - MAX_AGE - 1, subject: "alice" } },
    });
    expectStepUp(older);
    await expectRefusedClean(shipped, older);
    expect(older.description).toMatch(/older than the high-risk-authority floor allows/);
  });

  it("the age bound at the decision: a login inside the bound at the rendering and past it at the decision is refused, with nothing created (#1802)", async () => {
    const t = now();
    const clock = vi.spyOn(shipped.as.kernel, "nowDate").mockReturnValue(new Date(t * 1000));
    const aged = await authorize(shipped, {
      authority: REMIT,
      approval: { browser: { sub: "bob", acr: "mfa", auth_time: t - MAX_AGE, subject: "alice" } },
      // The page rendered to a login exactly at the bound; it ages a second before the decision.
      beforeDecide: () => clock.mockReturnValue(new Date((t + 1) * 1000)),
    });
    expect(aged.rendered.status).toBe(200);
    await expectRefusedClean(shipped, aged);
    expect(aged.description).toMatch(/older than the high-risk-authority floor allows/);
  });

  it("classifies the complete derived set: a high-risk entry after a low-risk one still invokes the floor", async () => {
    const weak = await authorize(shipped, { authority: MIXED, approval: { browser: { sub: "bob", acr: "password", subject: "alice" } } });
    expectStepUp(weak);
    await expectRefusedClean(shipped, weak);
    const headless = await authorize(shipped, { authority: MIXED, approval: { headless: { sub: "bob", acr: "mfa", subject: "alice" } } });
    expectStepUp(headless);
    await expectRefusedClean(shipped, headless);
    const strong = await authorize(shipped, { authority: MIXED, approval: { browser: { sub: "bob", acr: "mfa", subject: "alice" } } });
    expect(strong.code, strong.description).toBeTruthy();
  });

  it("leaves low-risk authority alone: a headless approval of read-only authority still completes", async () => {
    const r = await authorize(shipped, { authority: READ, approval: { headless: { sub: "bob", acr: "password", subject: "alice" } } });
    expect(r.code, r.description).toBeTruthy();
    expect(r.missions).toBe(1);
  });

  it("refuses admitted authority the classification does not name: unclassified authority fails closed", async () => {
    const r = await authorize(override, {
      authority: [{ type: "mission_resource_access", resource: PAYMENTS, actions: ["payments:vendor.read"] }],
      approval: { browser: { sub: "bob", acr: "mfa", subject: "alice" } },
    });
    // No login can lift it, so the rendering refuses it for every Approver,
    // as a derivation refusal (#1802); the decision refuses it again.
    expect(r.rendered.status).toBe(400);
    expect(JSON.parse(r.rendered.html)).toMatchObject({ error: "access_denied" });
    await expectRefusedClean(override, r);
    expect(r.description).toMatch(/does not name payments:vendor\.read/);
  });
});

describe("the floor and the client's requested strength are conjunctive (@spec mission#approval-authentication, #826, D425)", () => {
  // On the override AS, invoice.read is high-risk, so Alice's own read-only
  // Mission can carry openid and a requested acr_values.
  it("a satisfied weaker request does not relax the floor: Alice requests and achieves password, and the floor refuses", async () => {
    const r = await authorize(override, {
      scope: "openid",
      extra: { acr_values: "password" },
      approval: { browser: { sub: "alice", acr: "password" } },
    });
    expectStepUp(r);
    await expectRefusedClean(override, r);
    expect(r.description).toMatch(/high-risk-authority floor/);
  });

  it("a satisfied floor does not satisfy a stronger unmet request: Alice achieves mfa, requests passkey, and the request check refuses", async () => {
    const r = await authorize(override, {
      scope: "openid",
      extra: { acr_values: "passkey" },
      approval: { browser: { sub: "alice", acr: "mfa" } },
    });
    expectStepUp(r);
    expect(r.error).toBe("access_denied");
    expect(r.missions).toBe(0);
    expect(r.grants).toBe(0);
    expect(r.description).toMatch(/requested acr_values/);
  });

  it("both satisfied: Alice achieves and requests mfa, and the approval completes", async () => {
    const r = await authorize(override, {
      scope: "openid",
      extra: { acr_values: "mfa" },
      approval: { browser: { sub: "alice", acr: "mfa" } },
    });
    expect(r.code, r.description).toBeTruthy();
    expect(r.missions).toBe(1);
  });
});

describe("the floor over a consented authority ceiling (@spec mission#approval-authentication, progressive#progressive-authorization, #1255)", () => {
  // The derived set is read-only, which invokes no floor; the ceiling admits
  // payment execution and remittance, which a later drawdown could grant
  // under this consent with no Approver authenticating.
  it("offers a ceiling admitting floor-class authority only to a login that meets the floor over it: a password Approver sees the page without it and can consent none (#1802)", async () => {
    const r = await authorize(progressive, {
      authority: READ,
      ceiling: CEILING_CONSENT,
      approval: { browser: { sub: "bob", acr: "password", subject: "alice" } },
    });
    // The derived set invokes no floor, so the page renders, without the offer.
    expect(r.rendered.status).toBe(200);
    expect(r.rendered.html).toContain("Derived authority (what approval grants)");
    expect(r.rendered.html).not.toContain('class="authority-ceiling"');
    expect(r.rendered.html).not.toContain("payments:remittance.send");
    expect(r.error).toBe("invalid_request");
    expect(r.description).toBe("the decision consents a ceiling the approval page did not render");
    expect(r.code).toBeUndefined();
    expect(r.missions).toBe(0);
    expect(r.grants).toBe(0);
    // Without the ceiling, the same derived set and login are approved: the ceiling invoked the floor.
    const uncapped = await authorize(progressive, {
      authority: READ,
      approval: { browser: { sub: "bob", acr: "password", subject: "alice" } },
    });
    expect(uncapped.code, uncapped.description).toBeTruthy();
    expect(uncapped.missions).toBe(1);
  });

  it("refuses a ceiling admitting floor-class authority at the decision when the login ages past the floor after the rendering: access_denied, with no Mission, Grant or code (#1255, #1802)", async () => {
    const t = now();
    const clock = vi.spyOn(progressive.as.kernel, "nowDate").mockReturnValue(new Date(t * 1000));
    const r = await authorize(progressive, {
      authority: READ,
      ceiling: CEILING_CONSENT,
      approval: { browser: { sub: "bob", acr: "mfa", auth_time: t - MAX_AGE, subject: "alice" } },
      beforeDecide: () => clock.mockReturnValue(new Date((t + 1) * 1000)),
    });
    // The page offered the ceiling to the login inside the bound.
    expect(r.rendered.status).toBe(200);
    expect(r.rendered.html).toContain('class="authority-ceiling"');
    await expectRefusedClean(progressive, r);
    expect(r.description).toMatch(/older than the high-risk-authority floor allows/);
  });

  it("approves the same ceiling for an mfa Approver inside the age bound, and the Mission records it", async () => {
    const r = await authorize(progressive, {
      authority: READ,
      ceiling: CEILING_CONSENT,
      approval: { browser: { sub: "bob", acr: "mfa", auth_time: now() - 1, subject: "alice" } },
    });
    expect(r.code, r.description).toBeTruthy();
    expect(r.missions).toBe(1);
    const created = progressive.as.kernel.allMissions().at(-1);
    expect(created?.authority_ceiling?.map(({ resource_contract: _ref, ...e }) => e)).toEqual(PAYMENTS_CEILING);
    expect(created?.authority_ceiling).toEqual(
      (assembledCeilingOffer(CEILING_CONSENT as never, progressive.as.kernel.resourceContracts()) as { authority_ceiling: AuthorityEntry[] }).authority_ceiling,
    );
    expect(created?.drawdown_policy?.id).toBe("drawdown-std");
    expect(typeof created?.ceiling_hash).toBe("string");
  });

  it("refuses a consented drawdown_policy the issuer does not hold, at an unknown id or another version, invalid_request before any write: no grant, Mission or code", async () => {
    for (const drawdownPolicy of [{ id: "drawdown-unknown", version: "1" }, { id: "drawdown-std", version: "2" }]) {
      const r = await authorize(progressive, {
        authority: READ,
        ceiling: { ...CEILING_CONSENT, drawdown_policy: drawdownPolicy },
        approval: { browser: { sub: "bob", acr: "mfa", auth_time: now() - 1, subject: "alice" } },
      });
      const label = JSON.stringify(drawdownPolicy);
      expect(r.error, label).toBe("invalid_request");
      expect(r.description, label).toBe("drawdown_policy names no policy this issuer holds at that version");
      expect(r.code, label).toBeUndefined();
      expect(r.missions, label).toBe(0);
      expect(r.grants, label).toBe(0);
    }
  });
});

describe("the floor's classification agrees with the deployment's operation definitions (@spec mission#approval-authentication, #826, D425)", () => {
  const payments = APPROVAL_FLOOR.classification.find((c) => c.resource === PAYMENTS);
  const highRisk = new Set(APPROVAL_FLOOR.floors.flatMap((f) => f.applies_to));

  it("the high-risk payments actions are exactly those with an irreversible or external-commitment operation", () => {
    const fromOperations = new Set(
      Object.values(TOOL_ACTIONS)
        .filter((m) => m.actionClass === "irreversible_action" || m.actionClass === "external_commitment")
        .map((m) => m.action),
    );
    const fromFloor = new Set(
      Object.entries(payments?.actions ?? {})
        .filter(([, cls]) => highRisk.has(cls))
        .map(([action]) => action),
    );
    expect([...fromFloor].sort()).toEqual([...fromOperations].sort());
    expect([...fromFloor].sort()).toEqual(["payments:payment.execute", "payments:payment.reverse", "payments:remittance.send"]);
    for (const m of Object.values(TOOL_ACTIONS)) expect(Object.keys(payments?.actions ?? {})).toContain(m.action);
  });

  it("every action of every configured ceiling is classified, so fail-closed classification refuses no configured path", () => {
    const ceilings = [...DERIVATION_POLICY.ceiling, ...AUTHORITY_SOURCES.entries.flatMap((e) => e.ceiling)];
    for (const entry of ceilings) {
      const c = APPROVAL_FLOOR.classification.find((x) => x.type === entry.type && x.resource === entry.resource);
      expect(c, `${entry.type} at ${entry.resource}`).toBeDefined();
      for (const action of entry.actions) expect(Object.keys(c?.actions ?? {}), action).toContain(action);
    }
  });
});

describe("evaluateApprovalFloor guards the achieved context (@spec mission#approval-authentication, #826, D425)", () => {
  const t = 2_000_000_000;
  const remit = REMIT;

  it("refuses a missing or malformed achieved context", () => {
    for (const achieved of [{}, { acr: "", auth_time: t }, { acr: "mfa", auth_time: t + 0.5 }, { acr: "mfa", auth_time: "now" }, { acr: 1, auth_time: t }]) {
      expect(evaluateApprovalFloor(APPROVAL_FLOOR, remit, achieved, { interactive: true, nowSeconds: t }).outcome).toBe("refused");
    }
  });

  it("refuses an authentication time in the future", () => {
    const out = evaluateApprovalFloor(APPROVAL_FLOOR, remit, { acr: "mfa", auth_time: t + 1 }, { interactive: true, nowSeconds: t });
    expect(out).toEqual({ outcome: "refused", reason: "the Approver's authentication time is in the future" });
  });

  it("every invoked floor must hold: a second floor the same class invokes refuses what the first accepts", () => {
    const two: ApprovalFloorPolicy = {
      ...APPROVAL_FLOOR,
      floors: [
        ...APPROVAL_FLOOR.floors,
        { id: "fresh-commitments", applies_to: ["external_commitment"], approval_surface: "browser", accepted_acr: ["mfa"], max_authentication_age_seconds: 60 },
      ],
    };
    expect(evaluateApprovalFloor(two, remit, { acr: "mfa", auth_time: t - 120 }, { interactive: true, nowSeconds: t }).outcome).toBe("refused");
    expect(evaluateApprovalFloor(two, remit, { acr: "mfa", auth_time: t - 30 }, { interactive: true, nowSeconds: t })).toEqual({
      outcome: "satisfied",
      floors: ["high-risk-authority", "fresh-commitments"],
    });
  });

  it("is not applicable to low-risk authority, whatever the approval surface", () => {
    expect(evaluateApprovalFloor(APPROVAL_FLOOR, READ, {}, { interactive: false, nowSeconds: t })).toEqual({ outcome: "not_applicable" });
  });
});

describe("the floor covers a consumption bound the Mission Intent carries (@spec mission#approval-authentication, #2032)", () => {
  const t = 2_000_000_000;

  it("a consumption bound invokes the floor whatever the derived authority: refused below it, satisfied at it, not applicable without one", () => {
    const bound = { interactive: true, nowSeconds: t, consumptionBound: true };
    expect(evaluateApprovalFloor(APPROVAL_FLOOR, READ, { acr: "password", auth_time: t - 10 }, bound).outcome).toBe("refused");
    expect(evaluateApprovalFloor(APPROVAL_FLOOR, READ, { acr: "mfa", auth_time: t - 10 }, bound)).toEqual({
      outcome: "satisfied",
      floors: ["high-risk-authority"],
    });
    expect(evaluateApprovalFloor(APPROVAL_FLOOR, READ, {}, { interactive: false, nowSeconds: t, consumptionBound: true }).outcome).toBe("refused");
    expect(evaluateApprovalFloor(APPROVAL_FLOOR, READ, { acr: "password", auth_time: t - 10 }, { interactive: true, nowSeconds: t, consumptionBound: false })).toEqual({
      outcome: "not_applicable",
    });
  });

  it("refuses a consumption bound that no published floor names, whatever the Approver's authentication", () => {
    const unnamed: ApprovalFloorPolicy = {
      ...APPROVAL_FLOOR,
      floors: APPROVAL_FLOOR.floors.map((f) => ({ ...f, applies_to: f.applies_to.filter((c) => c !== "consumption_bound") })),
    };
    const out = evaluateApprovalFloor(unnamed, READ, { acr: "mfa", auth_time: t - 10 }, { interactive: true, nowSeconds: t, consumptionBound: true });
    expect(out).toMatchObject({ outcome: "refused", unclassified: true });
  });

  it("reads Mission Metering's four Intent bounds, and nothing else, as a consumption bound", () => {
    for (const m of ["max_budget", "max_calls", "max_duration", "max_egress_volume"]) {
      expect(carriesConsumptionBound({ goal: "g", [m]: {} }), m).toBe(true);
    }
    for (const intent of [{ goal: "g" }, { goal: "g", budget: {} }, [], null, "max_budget"]) {
      expect(carriesConsumptionBound(intent)).toBe(false);
    }
  });
});

describe("evaluateApprovalFloor classifies through the shared matcher (@spec mission#approval-authentication, resource-access#subset, #1440)", () => {
  const t = 2_000_000_000;
  const SERVICE = "https://erp.example.com";
  const ADMIN = `${SERVICE}/admin`;
  const policy: ApprovalFloorPolicy = {
    ...APPROVAL_FLOOR,
    classification: [
      { type: "mission_resource_access", resource: SERVICE, actions: { "erp:read": "consequential_read", "erp:close": "consequential_read" } },
      { type: "mission_resource_access", resource: ADMIN, actions: { "erp:read": "consequential_read", "erp:close": "privileged_administration" } },
    ],
  };
  const at = (resource: string, actions: string[], resource_match?: "prefix"): AuthorityEntry[] => [
    { type: "mission_resource_access", resource, ...(resource_match ? { resource_match } : {}), actions },
  ];
  const headless = { interactive: false, nowSeconds: t };

  it("an entry beneath a classified service is classified by it; a prefix entry reaching a finer classified resource meets that classification too; one no classification contains, or a sibling sharing its characters, is unclassified", () => {
    // Exact and prefix descendants of the service root: the root's low-risk class.
    expect(evaluateApprovalFloor(policy, at(`${SERVICE}/invoices/inv-1`, ["erp:read"]), {}, headless)).toEqual({ outcome: "not_applicable" });
    expect(evaluateApprovalFloor(policy, at(`${SERVICE}/invoices`, ["erp:close"], "prefix"), {}, headless)).toEqual({ outcome: "not_applicable" });
    // A prefix entry at the service root reaches the admin tree, whose class invokes the floor.
    expect(evaluateApprovalFloor(policy, at(SERVICE, ["erp:close"], "prefix"), {}, headless).outcome).toBe("refused");
    expect(evaluateApprovalFloor(policy, at(SERVICE, ["erp:close"], "prefix"), { acr: "mfa", auth_time: t - 10 }, { interactive: true, nowSeconds: t })).toEqual({
      outcome: "satisfied",
      floors: ["high-risk-authority"],
    });
    // Beneath the admin tree, the admin classification applies as well as the root's.
    expect(evaluateApprovalFloor(policy, at(`${ADMIN}/users`, ["erp:close"]), {}, headless).outcome).toBe("refused");
    // A host sharing the service's characters, and a prefix entry broader than
    // the only classification of its host, are unclassified.
    const adminOnly: ApprovalFloorPolicy = { ...policy, classification: [policy.classification[1] as ApprovalFloorPolicy["classification"][number]] };
    for (const [p, entry] of [
      [policy, at("https://erp.example.com.evil/invoices", ["erp:read"])],
      [adminOnly, at(SERVICE, ["erp:read"], "prefix")],
    ] as const) {
      const out = evaluateApprovalFloor(p, entry, {}, headless);
      expect(out.outcome, entry[0]?.resource).toBe("refused");
      expect(out.outcome === "refused" ? out.reason : "", entry[0]?.resource).toMatch(/unclassified authority is refused/);
    }
  });
});

describe("the published floor policy loads strictly (@spec mission#approval-authentication, #826, D425)", () => {
  const valid = {
    policy_id: "p",
    deployment_scope: "s",
    floors: [{ id: "f", applies_to: ["irreversible_action"], approval_surface: "browser", accepted_acr: ["mfa"], max_authentication_age_seconds: 300 }],
    classification: [{ type: "mission_resource_access", resource: "https://r.example", actions: { "a:b": "irreversible_action" } }],
  };

  it("loads a valid policy", () => {
    expect(loadApprovalFloor(JSON.stringify(valid)).floors[0]?.accepted_acr).toEqual(["mfa"]);
  });

  it("loads a floor whose applies_to names consumption_bound (#2032)", () => {
    const bound = { ...valid, floors: [{ ...valid.floors[0], applies_to: ["irreversible_action", "consumption_bound"] }] };
    expect(loadApprovalFloor(JSON.stringify(bound)).floors[0]?.applies_to).toEqual(["irreversible_action", "consumption_bound"]);
  });

  it("loads a classification's cross_domain statement, and leaves it absent where the classification states none (@spec mission-template#prohibited-classes, #1710)", () => {
    const stated = { ...valid, classification: [{ ...valid.classification[0], cross_domain: true }] };
    expect(loadApprovalFloor(JSON.stringify(stated)).classification[0]?.cross_domain).toBe(true);
    expect(Object.hasOwn(loadApprovalFloor(JSON.stringify(valid)).classification[0] ?? {}, "cross_domain")).toBe(false);
  });

  it.each([
    ["an unknown member", { ...valid, extra: true }],
    ["an unknown action class", { ...valid, classification: [{ ...valid.classification[0], actions: { "a:b": "risky" } }] }],
    ["an empty accepted_acr", { ...valid, floors: [{ ...valid.floors[0], accepted_acr: [] }] }],
    ["a non-positive age bound", { ...valid, floors: [{ ...valid.floors[0], max_authentication_age_seconds: 0 }] }],
    ["a second classification for one type and resource", { ...valid, classification: [valid.classification[0], valid.classification[0]] }],
    ["no floors", { ...valid, floors: [] }],
    ["a headless approval surface", { ...valid, floors: [{ ...valid.floors[0], approval_surface: "headless" }] }],
    ["a cross_domain statement that is not a boolean (#1710)", { ...valid, classification: [{ ...valid.classification[0], cross_domain: "yes" }] }],
    ["consumption_bound as an action's class, which no action carries (#2032)", { ...valid, classification: [{ ...valid.classification[0], actions: { "a:b": "consumption_bound" } }] }],
  ])("refuses %s", (_case, policy) => {
    expect(() => loadApprovalFloor(JSON.stringify(policy))).toThrow(/approval-floor\.json/);
  });

  it("refuses a duplicated member", () => {
    expect(() => loadApprovalFloor('{"policy_id":"a","policy_id":"b"}')).toThrow(/ambiguous policy/);
  });

  it("refuses a statement that declares no deployment scope, or an empty one", () => {
    const { deployment_scope: _omitted, ...unscoped } = valid;
    for (const policy of [unscoped, { ...valid, deployment_scope: "" }]) {
      expect(() => loadApprovalFloor(JSON.stringify(policy))).toThrow(/deployment_scope must be a non-empty string/);
    }
  });
});

describe("the deployment publishes its approval-authentication floor (@spec mission#approval-authentication, #1503, D620)", () => {
  // The binding's four high-risk classes: three action kinds, and a cumulative
  // consumption bound, which the Mission Intent carries (#2032).
  const HIGH_RISK = ["irreversible_action", "external_commitment", "privileged_administration", "consumption_bound"] as const;

  it("the published statement (config/approval-floor.json, the AS's default floor) declares its deployment scope and, for every high-risk class, a minimum Approver authentication: a browser surface, accepted acr values and an age bound", () => {
    expect(APPROVAL_FLOOR.policy_id).toMatch(/\S/);
    expect(APPROVAL_FLOOR.deployment_scope).toMatch(/\S/);
    for (const cls of HIGH_RISK) {
      const floors = APPROVAL_FLOOR.floors.filter((f) => f.applies_to.includes(cls));
      expect(floors.length, `a published floor for ${cls}`).toBeGreaterThan(0);
      for (const f of floors) {
        expect(f.approval_surface, `${cls} ${f.id}`).toBe("browser");
        expect(f.accepted_acr.length, `${cls} ${f.id}`).toBeGreaterThan(0);
        expect(f.max_authentication_age_seconds, `${cls} ${f.id}`).toBeGreaterThan(0);
      }
    }
  });
});

describe("a recorded direct approval carries the approval surface's authentication (@spec approval-governance#assertion-authority, #1470)", () => {
  const recordOf = (missionId: string) => {
    const record = recording.as.kernel.governanceRecords.forMission(missionId);
    if (!record) throw new Error("no record");
    return record;
  };
  const resolveKey = () => recording.as.kernel.statusVerificationKey();

  it("records the browser login's acr and auth_time as the Approver's human assertion, and the record re-checks", async () => {
    const authTime = now() - 30;
    const r = await authorize(recording, {
      authority: REMIT,
      approval: { browser: { sub: "bob", acr: "mfa", auth_time: authTime, subject: "alice" } },
    });
    expect(r.code, r.description).toBeTruthy();
    const mission = recording.as.kernel.allMissions().at(-1) as MissionRecord;
    expect(mission.approval_basis).toMatchObject({ type: "direct", adjudication: { kind: "human", governance_record: true } });
    expect(recordOf(mission.id).assertions).toEqual([
      {
        assertion_id: "ast_human",
        principal: { iss: RECORDING_ISSUER, sub: "bob" },
        kind: "human",
        decision: "approve",
        decided_at: mission.created_at,
        authority: { auth_time: new Date(authTime * 1000).toISOString(), acr: "mfa" },
      },
    ]);
    expect(recheckApprovalGovernanceRecord(recording.as.kernel, mission.id, { resolveKey })).toEqual({ rechecked: true });
  });

  it("takes acr from the achieved authentication, never from the request's acr_values", async () => {
    const r = await authorize(recording, {
      scope: "openid",
      extra: { acr_values: "password mfa" },
      approval: { browser: { sub: "alice", acr: "mfa" } },
    });
    expect(r.code, r.description).toBeTruthy();
    const mission = recording.as.kernel.allMissions().at(-1) as MissionRecord;
    expect((recordOf(mission.id).assertions[0] as { authority: { acr: string } }).authority.acr).toBe("mfa");
    expect(recheckApprovalGovernanceRecord(recording.as.kernel, mission.id, { resolveKey })).toEqual({ rechecked: true });
  });
});
