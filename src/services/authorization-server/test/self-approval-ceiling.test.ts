/**
 * @spec mission#approval-authentication, progressive#progressive-authorization,
 * progressive#ceiling-reconsent (Governance D37; D1494): write-bearing
 * authority needs an Approver who is not the Subject and holds the approver
 * role, and a consented ceiling is authority a later drawdown grants with no
 * Approver at all. So the distinct-Approver rule reads the derived Authority
 * Set and the consented ceiling together, as the direct approval rule does,
 * at the Mission approval page, its decision route and an Expansion
 * deferral's re-consent.
 *
 * Every self-approval here is Bob's, a Subject who also holds the approver
 * role, so only his being the Subject can refuse. Alice, approving for Bob,
 * is a distinct Approver without the role, so only the role can refuse her. The write is
 * `payments:payment.schedule`: a write action the published Progressive
 * classification calls `consequential_write`, so a drawdown grants it by
 * policy alone, with no fresh approval, once a ceiling admits it.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, CANONICAL_RESOURCE, DERIVATION_POLICY, PROGRESSIVE_PROFILE } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { RENDER_REVISION_HEADER } from "../src/adapters/approval-render-revision.js";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { classifyEntry } from "../src/kernel/approval-floor.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { assembledCeilingOffer, type CeilingConsent, progressiveFromProfile } from "../src/kernel/progressive.js";
import type { AuthorityEntry, MissionRecord } from "../src/kernel/types.js";
import { floorApprovalHeaders, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const READ = ["payments:invoice.read"];
const SCHEDULE = "payments:payment.schedule";
const VENDOR = "payments:vendor.read";
const STD = { id: "drawdown-std", version: "1" };

/** The payments ceiling of the derivation policy: its read entry, then its write entry. */
const PAYMENTS = DERIVATION_POLICY.ceiling.filter((e) => e.resource === RESOURCE) as unknown as AuthorityEntry[];
/** The read entry alone: invoice.list, invoice.read and vendor.read. */
const READ_CEILING = PAYMENTS.slice(0, 1);
/** The read entry and a write entry naming only the schedule action. */
const WRITE_CEILING = [...READ_CEILING, { ...(PAYMENTS[1] as AuthorityEntry), actions: [SCHEDULE] }];

/** Bob approving for himself: a Subject who holds the approver role. */
const BOB_SELF = { sub: "bob", subject: null } as const;
/** Bob approving for Alice: a distinct Approver holding the role. */
const BOB_FOR_ALICE = { sub: "bob", subject: "alice" } as const;
/** Dana approving for Bob: a distinct Approver holding the role (configured below). */
const DANA_FOR_BOB = { sub: "dana", subject: "bob" } as const;
/** Alice approving for Bob: a distinct Approver without the approver role (configured below). */
const ALICE_FOR_BOB = { sub: "alice", subject: "bob" } as const;
type Principal = { sub: string; subject: string | null };

const READS = new Set(["payments:invoice.list", "payments:invoice.read", VENDOR]);
/** A proposal: read actions under the vendor constraint, write actions also under max_amount. */
const proposal = (actions: string[]) => {
  const reads = actions.filter((a) => READS.has(a));
  const writes = actions.filter((a) => !READS.has(a));
  return [
    ...(reads.length ? [{ type: "mission_resource_access", resource: RESOURCE, actions: reads, constraints: { vendors: ["acme"] } }] : []),
    ...(writes.length
      ? [
          {
            type: "mission_resource_access",
            resource: RESOURCE,
            actions: writes,
            constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
          },
        ]
      : []),
  ];
};
const intentJson = (goal: string) => JSON.stringify({ intent: { goal, target_resources: [RESOURCE], expires_at: EXPIRES_AT } });

const PUBLISHED = progressiveFromProfile(PROGRESSIVE_PROFILE);
/** The ceiling the deployment's approval surface offers, set by each case. */
let currentOffer: CeilingConsent | undefined;

const sessions = new ApprovalSessionStore();
let server: Server;
let issuer: string;
let as: BuiltAs;
let clientKey: CryptoKey;
let dpop: CryptoKeyPair;
let verifierSeq = 0;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    approvalSessions: sessions,
    activationPolicies: PUBLISHED.policies,
    progressive: { ...PUBLISHED.options, ceilingOffer: () => currentOffer },
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    // Dana, who holds the approver role, may approve for Bob and activate his
    // delegated source; so may Alice, who does not hold the role.
    approverApprovesFor: new Map([
      ["bob", new Set(["alice", "acme-accounts-payable"])],
      ["dana", new Set(["agt_ledger_reconciler", "bob"])],
      ["alice", new Set(["bob"])],
    ]),
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, activators: [...e.activators, "dana", "alice"] } : e)),
    },
  } as never);
  server.on("request", as.provider.callback());
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  dpop = await generateKeyPair("ES256", { extractable: true });
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  controlledClock.restore();
});

const clientAuth = async () => ({
  client_assertion: await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey),
  client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
});

/** POST /token as ap-agent with a DPoP proof, retrying once with a server nonce. */
async function token(params: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
  const send = async (nonce?: string) =>
    fetch(`${issuer}/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htm: "POST", htu: `${issuer}/token`, ...(nonce ? { nonce } : {}) })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpop.privateKey),
      },
      body: new URLSearchParams({ ...params, ...(await clientAuth()) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

type Jar = Map<string, string>;
const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
function keep(jar: Jar, res: Response): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

/** The ceiling as the page renders it and a decision consents it: the offer assembled from configuration. */
const rendered = (offer: CeilingConsent): CeilingConsent => assembledCeilingOffer(offer, as.kernel.resourceContracts()) ?? offer;

type Opened = { uid: string; jar: Jar; verifier: string };

/** PAR for `actions` as ap-agent and the authorization endpoint: the approval interaction it opened. */
async function open(actions: string[]): Promise<Opened> {
  const verifier = `self-approval-verifier-0123456789-0123456789-${verifierSeq++}`;
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_intent: intentJson("Read Acme invoices"),
      authorization_details: JSON.stringify(proposal(actions)),
      ...(await clientAuth()),
    }).toString(),
  });
  const parBody = (await par.json()) as { request_uri: string };
  expect(par.status, JSON.stringify(parBody)).toBe(201);
  const jar: Jar = new Map();
  const res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: parBody.request_uri })}`, { redirect: "manual" });
  keep(jar, res);
  const location = res.headers.get("location") ?? "";
  expect(location, location).toContain("/interaction/");
  return { uid: location.split("/interaction/")[1] as string, jar, verifier };
}

/** The approval page rendered to `who`: its status, HTML and revision, and the headers that authenticate `who`. */
async function render(o: Opened, who: Principal) {
  const headers = floorApprovalHeaders(sessions, o.uid, cookieOf(o.jar), who);
  const res = await fetch(`${issuer}/interaction/${o.uid}`, { headers });
  return { status: res.status, html: await res.text(), revision: res.headers.get(RENDER_REVISION_HEADER), headers };
}

/** Whether a page offers a ceiling for consent. */
const offersCeiling = (html: string) => html.includes('class="authority-ceiling"');

/**
 * `who`'s decision to approve on the rendering `page`, consenting `ceiling`
 * where given, followed to the client's redirect: the error or the code, and
 * how many Missions it created.
 */
async function decide(o: Opened, page: Awaited<ReturnType<typeof render>>, ceiling?: CeilingConsent) {
  const before = as.kernel.allMissions().length;
  let res = await fetch(`${issuer}/interaction/${o.uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { ...page.headers, "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve", render_revision: page.revision, ...(ceiling ?? {}) }),
  });
  keep(o.jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(o.jar) } });
    keep(o.jar, res);
    location = res.headers.get("location") ?? "";
  }
  const answer = location ? new URL(location).searchParams : new URLSearchParams();
  return {
    error: answer.get("error"),
    error_description: answer.get("error_description"),
    code: answer.get("code"),
    created: as.kernel.allMissions().length - before,
  };
}

/** The code's redemption: the Mission's access token and record. */
async function redeem(o: Opened, code: string): Promise<{ accessToken: string; mission: MissionRecord }> {
  const issued = await token({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: o.verifier, resource: RESOURCE });
  expect(issued.status, JSON.stringify(issued.body)).toBe(200);
  const id = (decodeJwt(issued.body.access_token as string) as { mission: { id: string } }).mission.id;
  return { accessToken: issued.body.access_token as string, mission: as.kernel.get(id) as MissionRecord };
}

/** An Expansion of the Mission `accessToken` belongs to, to `actions`: the token endpoint's status and body. */
const expand = (accessToken: string, actions: string[], goal = "Widen the invoice work") =>
  token({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    creation_request_id: crypto.randomUUID(),
    completion_mode: "deferred",
    mission_intent: intentJson(goal),
    authorization_details: JSON.stringify(proposal(actions)),
  });

/**
 * An Expansion that adds the write to `held`: what it was granted. A
 * synchronous answer is a policy drawdown: its successor's basis, who it is
 * granted under, and the actions the successor holds (sorted). Anything else
 * is reported as the error the endpoint answered.
 */
async function writeDrawdown(accessToken: string, held: string[] = READ) {
  const res = await expand(accessToken, [...held, SCHEDULE]);
  if (res.status !== 200) return { status: res.status, error: res.body.error };
  const successor = as.kernel.get(res.body.mission_id as string) as MissionRecord;
  return {
    status: res.status,
    basis: successor.approval_basis.type,
    consent_principal: successor.approval_basis.consent_principal.sub,
    actions: successor.authority_set.flatMap((e) => e.actions).sort(),
  };
}

describe("D37 over the consented ceiling at the Mission approval (@spec mission#approval-authentication, progressive#progressive-authorization, D1494)", () => {
  it("decisive: the Subject approving read-only authority for itself under a ceiling that holds a write is refused access_denied, creating nothing, so no drawdown ever grants the write without a fresh approval", async () => {
    // The floor classifies the scheduled payment a write, so the ceiling holding it is write-bearing (D1498).
    expect(classifyEntry(APPROVAL_FLOOR, { type: "mission_resource_access", resource: RESOURCE, actions: [SCHEDULE] })).toEqual({ by: "actions", classes: ["consequential_write"] });
    expect(PUBLISHED.options.actionClasses[SCHEDULE]).toBe("consequential_write");
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, BOB_SELF);
    expect(page.status, page.html.slice(0, 300)).toBe(200);
    const decided = await decide(o, page, rendered(currentOffer));
    // Where the approval issued a code, follow it to the write's drawdown, so
    // the outcome shows what an approval that should have been refused let
    // through: the Mission, its ceiling, and the write granted by policy.
    let mission: { subject: string; consent_principal: string; actions: string[]; ceiling_actions: string[] } | null = null;
    let drawdown: Awaited<ReturnType<typeof writeDrawdown>> | null = null;
    if (decided.code) {
      const issued = await redeem(o, decided.code);
      mission = {
        subject: issued.mission.subject.sub,
        consent_principal: issued.mission.approval_basis.consent_principal.sub,
        actions: issued.mission.authority_set.flatMap((e) => e.actions),
        ceiling_actions: (issued.mission.authority_ceiling ?? []).flatMap((e) => e.actions),
      };
      drawdown = await writeDrawdown(issued.accessToken);
    }
    expect({ error: decided.error, error_description: decided.error_description, created: decided.created, mission, drawdown }).toEqual({
      error: "access_denied",
      error_description: "write-bearing missions require a distinct approver",
      created: 0,
      mission: null,
      drawdown: null,
    });
  });

  it("control: the Subject approving read-only authority for itself under a read-only ceiling is offered it, approved, and draws a read down by policy", async () => {
    currentOffer = { authority_ceiling: READ_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, BOB_SELF);
    expect(page.status, page.html.slice(0, 300)).toBe(200);
    expect(offersCeiling(page.html)).toBe(true);
    const decided = await decide(o, page, rendered(currentOffer));
    expect([decided.error, decided.created], String(decided.error_description)).toEqual([null, 1]);
    const issued = await redeem(o, decided.code as string);
    expect([issued.mission.subject.sub, issued.mission.approval_basis.consent_principal.sub]).toEqual(["bob", "bob"]);
    const res = await expand(issued.accessToken, [...READ, "payments:invoice.list"]);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(as.kernel.get(res.body.mission_id as string)?.approval_basis.type).toBe("ceiling_drawdown");
  });

  it("control: a distinct Approver holding the role consents the same write-bearing ceiling, and a drawdown then grants the write by policy under that consent", async () => {
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, BOB_FOR_ALICE);
    expect(page.status, page.html.slice(0, 300)).toBe(200);
    expect(offersCeiling(page.html)).toBe(true);
    const decided = await decide(o, page, rendered(currentOffer));
    expect([decided.error, decided.created], String(decided.error_description)).toEqual([null, 1]);
    const issued = await redeem(o, decided.code as string);
    expect(issued.mission.subject.sub).toBe("alice");
    expect(await writeDrawdown(issued.accessToken)).toEqual({
      status: 200,
      basis: "ceiling_drawdown",
      consent_principal: "bob",
      actions: [...READ, SCHEDULE].sort(),
    });
  });

  it("the page withholds a write-bearing ceiling from the Subject approving for itself, which still approves its read-only authority without it", async () => {
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, BOB_SELF);
    expect(page.status, page.html.slice(0, 300)).toBe(200);
    expect(offersCeiling(page.html)).toBe(false);
    const decided = await decide(o, page);
    expect([decided.error, decided.created], String(decided.error_description)).toEqual([null, 1]);
    const issued = await redeem(o, decided.code as string);
    expect(issued.mission.authority_ceiling).toBeUndefined();
    expect(issued.mission.authority_set.flatMap((e) => e.actions)).toEqual(READ);
  });

  it("the decision refuses the Subject consenting a write-bearing ceiling another Approver's rendering offered on the same interaction, creating nothing", async () => {
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    // Dana may consent it for Bob, so her rendering offers the ceiling, retained for the interaction.
    const danas = await render(o, DANA_FOR_BOB);
    expect(danas.status, danas.html.slice(0, 300)).toBe(200);
    expect(offersCeiling(danas.html)).toBe(true);
    // Bob, the Subject, then renders the same interaction for himself and decides on his own rendering, consenting that ceiling.
    const bobs = await render(o, BOB_SELF);
    expect(bobs.status, bobs.html.slice(0, 300)).toBe(200);
    const decided = await decide(o, bobs, rendered(currentOffer));
    let drawdown: Awaited<ReturnType<typeof writeDrawdown>> | null = null;
    if (decided.code) drawdown = await writeDrawdown((await redeem(o, decided.code)).accessToken);
    expect({ error: decided.error, error_description: decided.error_description, created: decided.created, drawdown }).toEqual({
      error: "access_denied",
      error_description: "write-bearing missions require a distinct approver",
      created: 0,
      drawdown: null,
    });
  });

  it("the page withholds a write-bearing ceiling from a distinct Approver without the approver role, who still approves the read-only authority without it", async () => {
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, ALICE_FOR_BOB);
    expect(page.status, page.html.slice(0, 300)).toBe(200);
    const offered = offersCeiling(page.html);
    const decided = await decide(o, page);
    expect([decided.error, decided.created], String(decided.error_description)).toEqual([null, 1]);
    const issued = await redeem(o, decided.code as string);
    expect({
      offered,
      subject: issued.mission.subject.sub,
      consent_principal: issued.mission.approval_basis.consent_principal.sub,
      ceiling: issued.mission.authority_ceiling,
    }).toEqual({ offered: false, subject: "bob", consent_principal: "alice", ceiling: undefined });
  });

  it("the decision refuses a distinct Approver without the approver role consenting a write-bearing ceiling another Approver's rendering offered, creating nothing", async () => {
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    // Dana holds the role, so her rendering offers the ceiling, retained for the interaction.
    const danas = await render(o, DANA_FOR_BOB);
    expect(offersCeiling(danas.html)).toBe(true);
    // Alice, who may approve for Bob but holds no role, decides on her own rendering, consenting that ceiling.
    const alices = await render(o, ALICE_FOR_BOB);
    expect(alices.status, alices.html.slice(0, 300)).toBe(200);
    const decided = await decide(o, alices, rendered(currentOffer));
    let drawdown: Awaited<ReturnType<typeof writeDrawdown>> | null = null;
    if (decided.code) drawdown = await writeDrawdown((await redeem(o, decided.code)).accessToken);
    expect({ error: decided.error, error_description: decided.error_description, created: decided.created, drawdown }).toEqual({
      error: "access_denied",
      error_description: "write-bearing missions require a distinct approver",
      created: 0,
      drawdown: null,
    });
  });
});

/** An operation-based entry at the payments resource, which has a resource contract, naming no action: `actions` absent, then empty. */
const NAMING_NO_ACTION = [
  ["absent actions", { type: "mission_resource_access", resource: RESOURCE, constraints: { vendors: ["acme"] } }],
  ["empty actions", { type: "mission_resource_access", resource: RESOURCE, actions: [], constraints: { vendors: ["acme"] } }],
] as const;

describe("a deployment's ceiling offer whose operation-based entry names no action at a resource with a resource contract is not offered (@spec resource-access#resource-contract, progressive#progressive-authorization, D1494)", () => {
  it("the approval page renders without it, never a 500, and the request is approved without a ceiling", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, bare] of NAMING_NO_ACTION) {
      currentOffer = { authority_ceiling: [...READ_CEILING, bare as unknown as AuthorityEntry], drawdown_policy: STD };
      const o = await open(READ);
      const page = await render(o, BOB_FOR_ALICE);
      if (page.status !== 200) {
        outcomes[label] = { page: page.status, answer: page.html.slice(0, 200) };
        continue;
      }
      const decided = await decide(o, page);
      const ceiling = decided.code ? ((await redeem(o, decided.code)).mission.authority_ceiling ?? null) : null;
      outcomes[label] = { page: 200, offered: offersCeiling(page.html), error: decided.error, created: decided.created, ceiling };
    }
    const approvedWithout = { page: 200, offered: false, error: null, created: 1, ceiling: null };
    expect(outcomes).toEqual({ "absent actions": approvedWithout, "empty actions": approvedWithout });
  });
});

describe("D37 over a re-consented ceiling at an Expansion deferral's decision (@spec mission#approval-authentication, progressive#ceiling-reconsent, expansion#completion-modes, D1494)", () => {
  /** Bob's read-only Mission, approved by himself under the read-only ceiling: its access token. */
  async function selfApprovedReadOnly(): Promise<{ accessToken: string; mission: MissionRecord }> {
    currentOffer = { authority_ceiling: READ_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, BOB_SELF);
    const decided = await decide(o, page, rendered(currentOffer));
    expect([decided.error, decided.created], String(decided.error_description)).toEqual([null, 1]);
    return redeem(o, decided.code as string);
  }

  /** A read-only Expansion that falls back to a fresh approval: vendor.read is an external-communication action. */
  async function deferredReadOnly(accessToken: string): Promise<string> {
    const res = await expand(accessToken, [...READ, VENDOR], "Read Acme invoices and vendors");
    expect([res.status, res.body.error], JSON.stringify(res.body)).toEqual([400, "authorization_pending"]);
    return res.body.deferral_code as string;
  }

  /** The deferral page rendered to `who`, with the write-bearing re-consent offered. */
  async function renderDeferral(code: string, who: Principal) {
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const headers = floorApprovalHeaders(sessions, code, "", who);
    const res = await fetch(`${issuer}/expansions/deferrals/${code}`, { headers: { cookie: headers.cookie as string } });
    const html = await res.text();
    expect(res.status, html.slice(0, 300)).toBe(200);
    return { headers, revision: res.headers.get(RENDER_REVISION_HEADER) as string, html };
  }

  async function decideDeferral(code: string, page: Awaited<ReturnType<typeof renderDeferral>>, reconsent: boolean) {
    const res = await fetch(`${issuer}/expansions/deferrals/${code}/decide`, {
      method: "POST",
      headers: { ...page.headers, "content-type": "application/json" },
      body: JSON.stringify({ decision: "approve", render_revision: page.revision, ...(reconsent ? { reconsent: true } : {}) }),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  }

  /** The client's poll of an approved deferral: the successor's access token and record. */
  async function poll(code: string): Promise<{ accessToken: string; mission: MissionRecord }> {
    const res = await token({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    return { accessToken: res.body.access_token as string, mission: as.kernel.get(res.body.mission_id as string) as MissionRecord };
  }

  const stateOf = (code: string) =>
    (as.kernel.db.prepare("SELECT state FROM expansion_deferrals WHERE deferral_code = ?").get(code) as { state: string }).state;

  it("refuses the Subject re-consenting a write-bearing ceiling for its own read-only successor approval_forbidden, recording nothing, so no drawdown grants the write; it may still approve without the re-consent", async () => {
    const pred = await selfApprovedReadOnly();
    const code = await deferredReadOnly(pred.accessToken);
    const page = await renderDeferral(code, BOB_SELF);
    expect(page.html).toContain("payments:payment.schedule");
    const before = as.kernel.allMissions().length;
    const decided = await decideDeferral(code, page, true);
    // Where the re-consent was recorded, follow it to the write's drawdown.
    let drawdown: Awaited<ReturnType<typeof writeDrawdown>> | null = null;
    if (decided.status === 200) drawdown = await writeDrawdown((await poll(code)).accessToken, [...READ, VENDOR]);
    expect({ status: decided.status, body: decided.body, drawdown }).toEqual({
      status: 403,
      body: { error: "approval_forbidden", error_description: "write-bearing authority requires a distinct approver" },
      drawdown: null,
    });
    expect(stateOf(code)).toBe("authorization_pending");
    expect(as.kernel.allMissions().length).toBe(before);
    // Control: the same Subject approves its read-only successor without the re-consent; the chain keeps the read-only ceiling.
    const plain = await decideDeferral(code, page, false);
    expect(plain.status, JSON.stringify(plain.body)).toBe(200);
    const successor = (await poll(code)).mission;
    expect(successor.authority_set.flatMap((e) => e.actions).sort()).toEqual([...READ, VENDOR].sort());
    expect(successor.authority_ceiling).toEqual(pred.mission.authority_ceiling);
    expect(successor.ceiling_consent_principal?.sub).toBe("bob");
  });

  it("refuses a distinct Approver without the approver role re-consenting a write-bearing ceiling for the Subject's read-only successor approval_forbidden, recording nothing, so no drawdown grants the write", async () => {
    const pred = await selfApprovedReadOnly();
    const code = await deferredReadOnly(pred.accessToken);
    const page = await renderDeferral(code, ALICE_FOR_BOB);
    expect(page.html).toContain("payments:payment.schedule");
    const before = as.kernel.allMissions().length;
    const decided = await decideDeferral(code, page, true);
    let drawdown: Awaited<ReturnType<typeof writeDrawdown>> | null = null;
    if (decided.status === 200) drawdown = await writeDrawdown((await poll(code)).accessToken, [...READ, VENDOR]);
    expect({ status: decided.status, body: decided.body, drawdown }).toEqual({
      status: 403,
      body: { error: "approval_forbidden", error_description: "write-bearing authority requires a distinct approver" },
      drawdown: null,
    });
    expect(stateOf(code)).toBe("authorization_pending");
    expect(as.kernel.allMissions().length).toBe(before);
  });

  it("an Expansion deferral's page offers no re-consent of a deployment offer whose operation-based entry names no action at a resource with a resource contract, never a 500 (@spec resource-access#resource-contract, progressive#ceiling-reconsent, D1494)", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, bare] of NAMING_NO_ACTION) {
      const pred = await selfApprovedReadOnly();
      const code = await deferredReadOnly(pred.accessToken);
      currentOffer = { authority_ceiling: [...READ_CEILING, bare as unknown as AuthorityEntry], drawdown_policy: STD };
      const headers = floorApprovalHeaders(sessions, code, "", DANA_FOR_BOB);
      const res = await fetch(`${issuer}/expansions/deferrals/${code}`, { headers: { cookie: headers.cookie as string } });
      const html = await res.text();
      outcomes[label] = res.status === 200 ? { page: 200, offered: html.includes('class="reconsent-ceiling"') } : { page: res.status, answer: html.slice(0, 200) };
    }
    expect(outcomes).toEqual({ "absent actions": { page: 200, offered: false }, "empty actions": { page: 200, offered: false } });
  });

  it("control: a distinct Approver holding the role re-consents the write-bearing ceiling for the Subject's successor, and a drawdown then grants the write by policy under it", async () => {
    const pred = await selfApprovedReadOnly();
    const code = await deferredReadOnly(pred.accessToken);
    const page = await renderDeferral(code, DANA_FOR_BOB);
    const decided = await decideDeferral(code, page, true);
    expect(decided.status, JSON.stringify(decided.body)).toBe(200);
    const successor = await poll(code);
    expect(successor.mission.ceiling_consent_principal?.sub).toBe("dana");
    expect(await writeDrawdown(successor.accessToken, [...READ, VENDOR])).toEqual({
      status: 200,
      basis: "ceiling_drawdown",
      consent_principal: "dana",
      actions: [...READ, VENDOR, SCHEDULE].sort(),
    });
  });
});

describe("D37 rechecked at drawdown adjudication for a Mission stored before the rule, drawdowns unrecorded (@spec mission#approval-authentication, progressive#in-ceiling-expansion, D37, D1497)", () => {
  /**
   * Dana consents the write-bearing ceiling for Bob, then the stored record
   * is rewritten to the shape a Mission approved before D1494 has: Bob
   * consented it for himself. Bob holds the role, so only his being the
   * Subject can refuse. No anchor covers the consent principal.
   */
  async function storedBeforeTheRule(): Promise<{ accessToken: string; mission: MissionRecord }> {
    currentOffer = { authority_ceiling: WRITE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, DANA_FOR_BOB);
    const decided = await decide(o, page, rendered(currentOffer));
    expect([decided.error, decided.created], String(decided.error_description)).toEqual([null, 1]);
    const issued = await redeem(o, decided.code as string);
    const bob = { iss: issuer, sub: "bob" };
    as.kernel.db
      .prepare(
        "UPDATE missions SET approver_sub = 'bob', approval_basis_json = json_set(approval_basis_json, '$.consent_principal', json(?)), ceiling_json = json_set(ceiling_json, '$.ceiling_consent_principal', json(?)) WHERE id = ?",
      )
      .run(JSON.stringify(bob), JSON.stringify(bob), issued.mission.id);
    const seeded = as.kernel.get(issued.mission.id) as MissionRecord;
    expect([seeded.subject.sub, seeded.approval_basis.consent_principal.sub, seeded.ceiling_consent_principal?.sub ?? null]).toEqual(["bob", "bob", "bob"]);
    return { accessToken: issued.accessToken, mission: seeded };
  }

  const fallbackOf = (code: string) =>
    (as.kernel.db.prepare("SELECT drawdown_fallback_reason FROM expansion_deferrals WHERE deferral_code = ?").get(code) as { drawdown_fallback_reason: string | null })
      .drawdown_fallback_reason;

  it("decisive: the write is not drawn by policy; the Expansion goes to a fresh approval, governance_consent_ineligible recorded on its deferral, and no successor is created", async () => {
    expect(as.kernel.recordsCeilingDrawdowns).toBe(false);
    const pred = await storedBeforeTheRule();
    const before = as.kernel.allMissions().length;
    const res = await expand(pred.accessToken, [...READ, SCHEDULE]);
    const granted =
      res.status === 200 ? { basis: as.kernel.get(res.body.mission_id as string)?.approval_basis.type, actions: (as.kernel.get(res.body.mission_id as string) as MissionRecord).authority_set.flatMap((e) => e.actions).sort() } : null;
    expect({
      status: res.status,
      error: res.body.error ?? null,
      fallback: typeof res.body.deferral_code === "string" ? fallbackOf(res.body.deferral_code) : null,
      granted,
      created: as.kernel.allMissions().length - before,
      predecessor: as.kernel.get(pred.mission.id)?.state,
    }).toEqual({ status: 400, error: "authorization_pending", fallback: "governance_consent_ineligible", granted: null, created: 0, predecessor: "active" });
  });
});

describe("D37 at an unrecorded drawdown reads the approval-floor classification, not the retired write list (@spec mission#approval-authentication, progressive#in-ceiling-expansion, D37, D1498)", () => {
  /** A ceiling holding payment.reverse: the floor classifies it irreversible_action, and the retired write list never named it. */
  const REVERSE_CEILING = [...READ_CEILING, { ...(PAYMENTS[1] as AuthorityEntry), actions: ["payments:payment.reverse"] }];

  /**
   * Dana consents REVERSE_CEILING for Bob; with `asBob`, the stored record is
   * then rewritten to the shape a Mission approved before D1494 has, Bob
   * consenting it for himself. Bob holds the role, so only his being the
   * Subject can refuse.
   */
  async function consented(asBob: boolean): Promise<{ accessToken: string; mission: MissionRecord }> {
    currentOffer = { authority_ceiling: REVERSE_CEILING, drawdown_policy: STD };
    const o = await open(READ);
    const page = await render(o, DANA_FOR_BOB);
    const decided = await decide(o, page, rendered(currentOffer));
    expect([decided.error, decided.created], String(decided.error_description)).toEqual([null, 1]);
    const issued = await redeem(o, decided.code as string);
    if (!asBob) return issued;
    const bob = { iss: issuer, sub: "bob" };
    as.kernel.db
      .prepare(
        "UPDATE missions SET approver_sub = 'bob', approval_basis_json = json_set(approval_basis_json, '$.consent_principal', json(?)), ceiling_json = json_set(ceiling_json, '$.ceiling_consent_principal', json(?)) WHERE id = ?",
      )
      .run(JSON.stringify(bob), JSON.stringify(bob), issued.mission.id);
    return { accessToken: issued.accessToken, mission: as.kernel.get(issued.mission.id) as MissionRecord };
  }

  /** A read drawdown (invoice.list beside the held invoice.read): its status, fallback reason, and how many Missions it created. */
  async function readDrawdown(pred: { accessToken: string }) {
    const before = as.kernel.allMissions().length;
    const res = await expand(pred.accessToken, [...READ, "payments:invoice.list"]);
    const fallback =
      typeof res.body.deferral_code === "string"
        ? (as.kernel.db.prepare("SELECT drawdown_fallback_reason FROM expansion_deferrals WHERE deferral_code = ?").get(res.body.deferral_code) as {
            drawdown_fallback_reason: string | null;
          }).drawdown_fallback_reason
        : null;
    return { status: res.status, fallback, created: as.kernel.allMissions().length - before };
  }

  it("decisive: under Bob's self-consent of a ceiling holding payment.reverse, even a read drawdown goes to a fresh approval, governance_consent_ineligible, no successor created; control: Dana's consent of the same ceiling for Bob draws the read down by policy", async () => {
    expect(as.kernel.recordsCeilingDrawdowns).toBe(false);
    const self = await readDrawdown(await consented(true));
    const distinct = await readDrawdown(await consented(false));
    expect({ self, distinct }).toEqual({
      self: { status: 400, fallback: "governance_consent_ineligible", created: 0 },
      distinct: { status: 200, fallback: null, created: 1 },
    });
  });
});
