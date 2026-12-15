/**
 * @spec approval-ceremony#principals, approval-ceremony#sources,
 * approval-ceremony#leg, approval-ceremony#errors (#2095): the authorization
 * server refuses an approval by an Approver it does not authorize for the
 * Subject or under its governance policy, an approval whose authority lies
 * outside an organizational source's governed policy, one whose source it
 * cannot establish, and a workload or organizational Mission whose Subject is
 * a person. A refusal at the decision completes the authorization request
 * with the authorization error response `access_denied`, and creates no
 * Mission, no authorization code and no grant. The approval leg binds its
 * code to the client with PKCE `S256` only.
 *
 * The Mission Record configuration with the issuance-only capability set.
 * The service_owned case needs a source whose selector admits a person, so it
 * runs on a second server of the same configuration with that one source
 * changed. The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createHash } from "node:crypto";
import { type Server } from "node:http";
import { AUTHORITY_SOURCES, DERIVATION_POLICY } from "@mission/demo-data";
import { type CryptoKey, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { RENDER_REVISION_HEADER } from "../src/adapters/approval-render-revision.js";
import {
  ApprovalSessionStore,
  type AuthorityEntry,
  type AuthoritySourceResolver,
  buildAuthorizationServer,
  type BuiltAs,
  IntentError,
  type ProviderCapability,
  validateMissionIntent,
} from "../src/index.js";
import { floorApprovalHeaders, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const PORT = 14993;
const SERVICE_PORT = 14994;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);
const OPERATOR_SECRET = crypto.randomUUID();
const VERIFIER = "approval-ceremony-refusals-verifier-0123456789-0123456789";

const INTENT = {
  goal: "Reconcile the Q3 invoices",
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
/** Read-only authority inside every source this file uses. */
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];
/** Write-bearing authority the derivation policy admits and the organizational governed policy does not. */
const SCHEDULE = [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:payment.schedule"],
    constraints: { max_amount: { amount: "100.00", currency: "USD" }, vendors: ["acme"] },
  },
];

/** One assembled server of the Mission Record configuration and the keys of its clients. */
interface Harness {
  as: BuiltAs;
  server: Server;
  issuer: string;
  sessions: ApprovalSessionStore;
  keys: Map<string, CryptoKey>;
}

async function start(port: number, extra: Partial<Parameters<typeof buildAuthorizationServer>[0]> = {}): Promise<Harness> {
  const issuer = `http://localhost:${port}`;
  const sessions = new ApprovalSessionStore();
  const as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: "ap-agent", scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: OPERATOR_SECRET, owners: ["ap-agent"] }],
    },
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: sessions,
    capabilities: ISSUANCE_ONLY,
    ...extra,
  });
  const server = as.provider.listen(port);
  const keys = new Map<string, CryptoKey>();
  keys.set("ap-agent", (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  keys.set("governed-agent", (await importJWK(as.governedClientJwk as never, "ES256")) as CryptoKey);
  keys.set("ledger-reconciler", (await importJWK(as.ledgerReconcilerClientJwk as never, "ES256")) as CryptoKey);
  return { as, server, issuer, sessions, keys };
}

let main: Harness;
/** The service_owned source admits any Subject of its client, and Bob may activate it. */
let workload: Harness;

beforeAll(async () => {
  main = await start(PORT);
  workload = await start(SERVICE_PORT, {
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => {
        if (e.id !== "ledger-reconciler") return e;
        const { subjects: _subjects, ...rest } = e;
        return { ...rest, activators: [...e.activators, "bob"] };
      }),
    },
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(() => {
  main?.server.close();
  workload?.server.close();
  controlledClock.restore();
});

async function clientAssertion(h: Harness, client: string): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(h.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(h.keys.get(client) as CryptoKey);
}

async function challengeOf(verifier: string): Promise<string> {
  return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
}

/** One pushed authorization request carrying these parameters, authenticated by the client's assertion. */
async function push(h: Harness, client: string, form: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${h.issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: client,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      mission_intent: JSON.stringify({ intent: INTENT }),
      mission_expires_in: "600",
      ...form,
      client_assertion: await clientAssertion(h, client),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** Push the request with this proposal under an S256 challenge, and follow the client's authorization redirect. */
async function open(h: Harness, client: string, proposal: unknown[], verifier = VERIFIER): Promise<{ uid: string; cookie: string }> {
  const pushed = await push(h, client, {
    code_challenge: await challengeOf(verifier),
    code_challenge_method: "S256",
    authorization_details: JSON.stringify(proposal),
  });
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  const res = await fetch(`${h.issuer}/auth?${new URLSearchParams({ client_id: client, request_uri: String(pushed.body.request_uri) })}`, {
    redirect: "manual",
  });
  const location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  return {
    uid: location.split("/interaction/")[1] as string,
    cookie: res.headers
      .getSetCookie()
      .map((line) => line.split(";")[0] as string)
      .join("; "),
  };
}

/** The approval page as the principal these headers authenticate sees it. */
async function render(h: Harness, uid: string, headers: Record<string, string>) {
  const { "x-csrf-token": _csrf, ...viewing } = headers;
  const res = await fetch(`${h.issuer}/interaction/${uid}`, { headers: viewing });
  return { status: res.status, revision: res.headers.get(RENDER_REVISION_HEADER), text: await res.text() };
}

/**
 * Render, and where the page completes the request (#2095), follow the
 * completion to the client's redirect URI: what the client receives.
 */
async function renderToClient(h: Harness, uid: string, headers: Record<string, string>) {
  const { "x-csrf-token": _csrf, ...viewing } = headers;
  const res = await fetch(`${h.issuer}/interaction/${uid}`, { headers: viewing, redirect: "manual" });
  const page = { status: res.status, revision: res.headers.get(RENDER_REVISION_HEADER), text: await res.text() };
  if (res.status !== 303) return { ...page, completion: undefined };
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(h.issuer)) {
    const step = await fetch(location, { redirect: "manual", headers: { cookie: headers.cookie ?? "" } });
    location = step.headers.get("location") ?? "";
  }
  expect(location.startsWith(REDIRECT_URI), location).toBe(true);
  return { ...page, completion: new URL(location).searchParams };
}

/** What a decision answers: the approval surface's response, or what the client receives at its redirect URI. */
interface Decided {
  status: number;
  /** The approval surface's response body, when the decision does not complete the request. */
  body?: { error?: string; error_description?: string };
  code?: string;
  error?: string;
  description?: string;
}

/** Approve, then follow the completion to the client's redirect URI: what the client receives. */
async function decide(h: Harness, uid: string, headers: Record<string, string>, renderRevision?: string | null): Promise<Decided> {
  let res = await fetch(`${h.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve", ...(renderRevision ? { render_revision: renderRevision } : {}) }),
  });
  const status = res.status;
  if (status !== 303) {
    return { status, body: (await res.json()) as { error?: string; error_description?: string } };
  }
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(h.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: headers.cookie ?? "" } });
    location = res.headers.get("location") ?? "";
  }
  expect(location.startsWith(REDIRECT_URI), location).toBe(true);
  const q = new URL(location).searchParams;
  return {
    status,
    ...(q.get("code") ? { code: q.get("code") as string } : {}),
    ...(q.get("error") ? { error: q.get("error") as string } : {}),
    ...(q.get("error_description") ? { description: q.get("error_description") as string } : {}),
  };
}

/** The provider grant an approval on this interaction saves. */
const grantIdFor = (uid: string) => createHash("sha256").update(`mission-approval-grant:${uid}`).digest("base64url");

/** No Mission, no committed approval event and no grant for this interaction, and no Mission at all since `before`. */
async function expectNothingCreated(h: Harness, uid: string, before: number): Promise<void> {
  expect(h.as.kernel.findByApprovalEvent(`apev_${uid}`)).toBeUndefined();
  expect(h.as.kernel.allMissions()).toHaveLength(before);
  expect(await h.as.provider.Grant.find(grantIdFor(uid))).toBeUndefined();
}

/** The resolver the decision consults for the authority source. */
const sourceResolver = (h: Harness) =>
  (h.as.kernel as unknown as { sourceResolver: AuthoritySourceResolver }).sourceResolver;

/** Redeem an authorization code at the token endpoint with this verifier, under a DPoP proof. */
async function redeem(h: Harness, code: string, verifier: string): Promise<{ status: number; body: Record<string, unknown> }> {
  const dpopKeys = await generateKeyPair("ES256", { extractable: true });
  const dpopPub = await exportJWK(dpopKeys.publicKey);
  const htu = `${h.issuer}/token`;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: dpopPub })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpopKeys.privateKey),
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier,
        resource: RESOURCE,
        client_assertion: await clientAssertion(h, "ap-agent"),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

describe("an Approver not authorized for the Subject or under policy is refused access_denied (@spec approval-ceremony#principals, approval-ceremony#errors, #2095)", () => {
  it("completes the request access_denied when an Approver not authorized for the selected Subject decides, creating no Mission, code or grant", async () => {
    const before = main.as.kernel.allMissions().length;
    const flow = await open(main, "ap-agent", READ);
    // Dana holds the approver role and approves only for the ledger workload, not for Alice.
    const dana = floorApprovalHeaders(main.sessions, flow.uid, flow.cookie, { sub: "dana", subject: "alice" });
    // The page decides nothing: it shows Dana a notice and no revision.
    const page = await render(main, flow.uid, dana);
    expect(page.status).toBe(403);
    expect(page.revision).toBeNull();
    const decided = await decide(main, flow.uid, dana);
    expect(decided.status).toBe(303);
    expect(decided.code).toBeUndefined();
    expect(decided.error).toBe("access_denied");
    expect(decided.description).toBe("the Approver is not authorized to approve for the selected Subject");
    await expectNothingCreated(main, flow.uid, before);
  });

  it("completes the request access_denied when the Approver self-approves write-bearing authority, which policy reserves to a distinct Approver, creating no Mission, code or grant", async () => {
    const before = main.as.kernel.allMissions().length;
    const flow = await open(main, "ap-agent", SCHEDULE);
    // Bob approves for himself: he is a known Subject and needs no approve-for authority over himself.
    const bob = floorApprovalHeaders(main.sessions, flow.uid, flow.cookie, { sub: "bob", subject: null });
    const decided = await decide(main, flow.uid, bob);
    expect(decided.status).toBe(303);
    expect(decided.code).toBeUndefined();
    expect(decided.error).toBe("access_denied");
    expect(decided.description).toBe("write-bearing missions require a distinct approver");
    await expectNothingCreated(main, flow.uid, before);
    // Control: a distinct Approver with the approver role approves the same authority for Alice.
    const control = await open(main, "ap-agent", SCHEDULE);
    const forAlice = floorApprovalHeaders(main.sessions, control.uid, control.cookie);
    const shown = await render(main, control.uid, forAlice);
    expect(shown.status, shown.text.slice(0, 300)).toBe(200);
    expect((await decide(main, control.uid, forAlice, shown.revision)).code).toBeTruthy();
  });
});

describe("authority outside an organizational source's governed policy is refused access_denied (@spec approval-ceremony#sources, approval-ceremony#errors, #2095)", () => {
  it("completes the request access_denied from the approval page when the governed policy does not cover the requested authority, creating no Mission, code or grant", async () => {
    const before = main.as.kernel.allMissions().length;
    // Bob may activate the organizational source and approves for its principal.
    const flow = await open(main, "governed-agent", SCHEDULE);
    const bob = floorApprovalHeaders(main.sessions, flow.uid, flow.cookie, { subject: "acme-accounts-payable" });
    // No Approver can lift it, so the page renders nothing and completes the request.
    const page = await renderToClient(main, flow.uid, bob);
    expect(page.status).toBe(303);
    expect(page.revision).toBeNull();
    expect(page.completion?.get("code")).toBeNull();
    expect(page.completion?.get("error")).toBe("access_denied");
    expect(page.completion?.get("error_description")).toBe(
      "the derived Authority Set exceeds the authority of the organizational source 'acme-accounts-payable'",
    );
    // A decision on the completed request finds no pending interaction and approves nothing.
    const decided = await fetch(`${main.issuer}/interaction/${flow.uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers: { ...bob, "content-type": "application/json" },
      body: JSON.stringify({ decision: "approve" }),
    });
    expect(decided.status).toBe(400);
    expect(decided.headers.get("location")).toBeNull();
    await expectNothingCreated(main, flow.uid, before);
  });

  it("completes the request access_denied when the governed policy the source resolves at the decision does not cover the rendered authority, creating no Mission, code or grant", async () => {
    const before = main.as.kernel.allMissions().length;
    const flow = await open(main, "governed-agent", READ);
    const bob = floorApprovalHeaders(main.sessions, flow.uid, flow.cookie, { subject: "acme-accounts-payable" });
    const shown = await render(main, flow.uid, bob);
    expect(shown.status, shown.text.slice(0, 300)).toBe(200);
    // The same root, provenance, policy reference and catalog revision, with a
    // governed ceiling that does not name invoice reads.
    const resolver = sourceResolver(main);
    const original = resolver.resolveForApproval.bind(resolver);
    vi.spyOn(resolver, "resolveForApproval").mockImplementation((input) => {
      const resolved = original(input);
      const ceiling = (resolved.entry.ceiling as AuthorityEntry[]).map((c) => ({
        ...c,
        actions: c.actions.filter((a) => a !== "payments:invoice.read"),
      }));
      return { ...resolved, entry: { ...resolved.entry, ceiling } };
    });
    const decided = await decide(main, flow.uid, bob, shown.revision);
    expect(decided.status).toBe(303);
    expect(decided.code).toBeUndefined();
    expect(decided.error).toBe("access_denied");
    expect(decided.description).toBe(
      "the derived Authority Set exceeds the authority of the organizational source 'acme-accounts-payable'",
    );
    await expectNothingCreated(main, flow.uid, before);
  });
});

type Resolve = AuthoritySourceResolver["resolveForApproval"];

/**
 * Render the request to Bob for Alice, then let the source resolver fail at
 * the decision through `failure`; nothing injects the refusal itself. The
 * client receives `access_denied` with `description`, and nothing exists.
 */
async function expectUnestablishedSourceRefused(failure: (original: Resolve) => Resolve, description: string): Promise<void> {
  const before = main.as.kernel.allMissions().length;
  const flow = await open(main, "ap-agent", READ);
  const bob = floorApprovalHeaders(main.sessions, flow.uid, flow.cookie);
  const shown = await render(main, flow.uid, bob);
  expect(shown.status, shown.text.slice(0, 300)).toBe(200);
  const resolver = sourceResolver(main);
  const original = resolver.resolveForApproval.bind(resolver);
  vi.spyOn(resolver, "resolveForApproval").mockImplementation(failure(original));
  const decided = await decide(main, flow.uid, bob, shown.revision);
  expect(decided.status).toBe(303);
  expect(decided.code).toBeUndefined();
  expect(decided.error).toBe("access_denied");
  expect(decided.description).toBe(description);
  await expectNothingCreated(main, flow.uid, before);
}

describe("an authority source the decision cannot establish is refused access_denied (@spec approval-ceremony#sources, approval-ceremony#errors, #2095)", () => {
  it("completes the request access_denied when an unavailable source resolver answers the decision, creating no Mission, code or grant", async () => {
    await expectUnestablishedSourceRefused(
      () => () => {
        throw new Error("connect ECONNREFUSED");
      },
      "the authority-source resolver is unavailable",
    );
  });

  it("completes the request access_denied when a source resolver that answers for another Subject answers the decision, creating no Mission, code or grant", async () => {
    await expectUnestablishedSourceRefused(
      (original) => (input) => original({ ...input, subject: { iss: main.issuer, sub: "bob" } }),
      "the authority-source resolver answered for a different Subject, client, deployment or source",
    );
  });

  it("leaves the request pending when the source resolver is unavailable at the rendering, and a rendering after it recovers approves", async () => {
    const before = main.as.kernel.allMissions().length;
    const flow = await open(main, "ap-agent", READ);
    const bob = floorApprovalHeaders(main.sessions, flow.uid, flow.cookie);
    const resolver = sourceResolver(main);
    const down = vi.spyOn(resolver, "resolveForApproval").mockImplementation(() => {
      throw new Error("connect ECONNREFUSED");
    });
    let page: Awaited<ReturnType<typeof renderToClient>>;
    try {
      page = await renderToClient(main, flow.uid, bob);
    } finally {
      down.mockRestore();
    }
    // An outage is no refusal of the request: the page answers, and nothing reaches the client.
    expect(page.status).toBe(400);
    expect(page.completion).toBeUndefined();
    expect(page.revision).toBeNull();
    expect(JSON.parse(page.text)).toMatchObject({ error: "access_denied" });
    expect(main.as.kernel.allMissions()).toHaveLength(before);
    const shown = await render(main, flow.uid, bob);
    expect(shown.status, shown.text.slice(0, 300)).toBe(200);
    const decided = await decide(main, flow.uid, bob, shown.revision);
    expect(decided.status).toBe(303);
    expect(decided.code).toBeDefined();
  });
});

/**
 * Bob, who approves for Alice and may activate the source `client` resolves
 * for her, asks to approve a `source` Mission whose Subject is Alice, a
 * person. The page refuses it, no decision creates anything, and the approval
 * itself on the same kernel is refused with nothing stored.
 */
async function expectPersonSubjectRefused(h: Harness, client: string, source: "service_owned" | "organizational"): Promise<void> {
  const before = h.as.kernel.allMissions().length;
  const flow = await open(h, client, READ);
  const bob = floorApprovalHeaders(h.sessions, flow.uid, flow.cookie);
  const page = await render(h, flow.uid, bob);
  const decided = await decide(h, flow.uid, bob, page.revision);
  expect(decided.code).toBeUndefined();
  await expectNothingCreated(h, flow.uid, before);
  const human = `a ${source} Mission MUST NOT record the human principal 'alice' as its subject`;
  expect(page.status).toBe(400);
  expect(page.revision).toBeNull();
  expect(JSON.parse(page.text)).toEqual({ error: "access_denied", error_description: human });
  expect(decided.status).toBe(409);
  const approvalEventId = `apev-person-subject-${source}`;
  let refused: unknown;
  try {
    h.as.kernel.approve({
      intent: validateMissionIntent(JSON.stringify(INTENT)),
      proposedAuthority: READ as AuthorityEntry[],
      subject: { iss: h.issuer, sub: "alice" },
      approver: { iss: h.issuer, sub: "bob" },
      clientId: client,
      approvalEventId,
    });
  } catch (e) {
    refused = e;
  }
  expect(h.as.kernel.findByApprovalEvent(approvalEventId)).toBeUndefined();
  expect(h.as.kernel.allMissions()).toHaveLength(before);
  expect(refused).toBeInstanceOf(IntentError);
  expect((refused as IntentError).code).toBe("access_denied");
  expect((refused as Error).message).toBe(human);
}

describe("a workload or organizational Mission never has a person as its Subject (@spec approval-ceremony#sources, approval-ceremony#errors, #2095)", () => {
  it("refuses a service_owned approval whose Subject is a person, at the page and at the approval, and the kernel store holds no Mission", async () => {
    await expectPersonSubjectRefused(workload, "ledger-reconciler", "service_owned");
  });

  it("refuses an organizational approval whose Subject is a person, at the page and at the approval, and the kernel store holds no Mission", async () => {
    await expectPersonSubjectRefused(main, "governed-agent", "organizational");
  });
});

describe("the approval leg binds the authorization code to the client with PKCE S256 (@spec approval-ceremony#leg, #2095)", () => {
  it("refuses a pushed request whose code_challenge_method is plain with invalid_request", async () => {
    const res = await push(main, "ap-agent", { code_challenge: VERIFIER, code_challenge_method: "plain" });
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toBe("not supported value of code_challenge_method");
  });

  it("refuses a pushed request with no code_challenge with invalid_request", async () => {
    const res = await push(main, "ap-agent", {});
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toBe("Authorization Server policy requires PKCE to be used for this request");
  });

  it("refuses a code redeemed with the wrong verifier invalid_grant with no token, and a fresh code redeems with the right verifier", async () => {
    const approveFlow = async (): Promise<string> => {
      const flow = await open(main, "ap-agent", READ);
      const bob = floorApprovalHeaders(main.sessions, flow.uid, flow.cookie);
      const shown = await render(main, flow.uid, bob);
      expect(shown.status, shown.text.slice(0, 300)).toBe(200);
      const decided = await decide(main, flow.uid, bob, shown.revision);
      expect(decided.status).toBe(303);
      return decided.code as string;
    };
    const first = await approveFlow();
    expect(first).toBeTruthy();
    const wrong = await redeem(main, first, `${VERIFIER}-wrong`);
    expect(wrong.status, JSON.stringify(wrong.body)).toBe(400);
    expect(wrong.body.error).toBe("invalid_grant");
    expect(wrong.body.access_token).toBeUndefined();
    const fresh = await approveFlow();
    const right = await redeem(main, fresh, VERIFIER);
    expect(right.status, JSON.stringify(right.body)).toBe(200);
    expect(right.body.access_token).toBeTruthy();
  });
});
