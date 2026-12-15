/**
 * @spec commitments#approval-event (#2095): the authorization server
 * allocates `approval_event_id` before the decision commits and binds it to
 * the approval interaction, never to a `request_uri` or another value the
 * client supplies.
 *
 * The approval event a decision names is read from the server's own store:
 * the approval reservation a decision makes on its approval event before
 * anything commits, and the committed Mission's `approval_event_id`. The
 * tests never compute the identifier themselves, so they hold for any
 * allocation bound to the interaction.
 *
 * - Every delivery of a decision on one interaction, repeated or concurrent,
 *   names the one approval event the first delivery reserved before any
 *   Mission existed, and the code commits one Mission recording it.
 * - Two interactions hold two approval events, whatever client values they
 *   share: the identical Request Object (its `state` included) pushed twice,
 *   or one `request_uri` opened twice.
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
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const PORT = 15041;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);
const PKCE_VERIFIER = "approval-event-interaction-binding-verifier-0123456789";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const INTENT = {
  goal: "Reconcile the Q3 invoices",
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    capabilities: ISSUANCE_ONLY,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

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

/** A signed Request Object carrying the Intent and proposal above, with these extra claims. */
async function requestObject(claims: Record<string, unknown> = {}): Promise<string> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER))).toString("base64url");
  return new SignJWT({
    client_id: CLIENT,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    mission_expires_in: 600,
    mission_intent: { intent: INTENT },
    authorization_details: READ,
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

/** Push a Request Object at the PAR endpoint; returns its `request_uri`. */
async function push(request: string): Promise<string> {
  const res = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      request,
      client_assertion: await clientAssertion(),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return String(body.request_uri);
}

/**
 * Open a pushed request in a user agent of its own, where Bob is logged in on
 * the browser approval surface to approve for Alice. The approval page is
 * rendered once, so every decision this user agent delivers submits that one
 * form.
 */
async function open(requestUri: string) {
  const cookies = new Map<string, string>();
  const cookieHeader = () => [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, { redirect: "manual" });
  keep(res);
  const location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const login = { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 10, subject: "alice" };
  const headers = { ...browserApprovalHeaders(SESSIONS, uid, login, cookieHeader()), "content-type": "application/json" };
  const rendering = renderedRevision(ISSUER, uid, headers);
  /** Deliver Bob's approval of the rendered page. */
  const decide = async () => {
    const res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({ decision: "approve", render_revision: await rendering }),
    });
    keep(res);
    return res;
  };
  /** Follow a decision's redirect to the client's redirect URI: the code or error it carries. */
  const outcome = async (decided: Response) => {
    let next = decided.headers.get("location") ?? "";
    while (next.startsWith(ISSUER)) {
      const r = await fetch(next, { redirect: "manual", headers: { cookie: cookieHeader() } });
      keep(r);
      next = r.headers.get("location") ?? "";
    }
    const query = next ? new URL(next).searchParams : undefined;
    return { code: query?.get("code") ?? null, error: query?.get("error") ?? null };
  };
  return { decide, outcome };
}

/** Redeem a code: the Mission its access token names. */
async function redeem(code: string): Promise<string> {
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
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return (decodeJwt(String(body.access_token)).mission as { id: string }).id;
}

/** The approval events the server has reserved, read from its store. */
const reservedEvents = (): Set<string> =>
  new Set(
    (as.kernel.db.prepare("SELECT approval_event_id FROM approval_reservations").all() as Array<{ approval_event_id: string }>).map(
      (r) => r.approval_event_id,
    ),
  );
/** The approval events reserved since `before`. */
const reservedSince = (before: Set<string>): string[] => [...reservedEvents()].filter((e) => !before.has(e));
const missionCount = (): number => (as.kernel.db.prepare("SELECT COUNT(*) AS n FROM missions").get() as { n: number }).n;
/** The `approval_event_id` the Mission records. */
const eventOf = (missionId: string): string | undefined => as.kernel.get(missionId)?.approval_event_id;

describe("approval_event_id is allocated before the decision commits and names the approval interaction on the Mission Record configuration (@spec commitments#approval-event, #2095)", () => {
  it("a decision delivered twice on one interaction names the one approval event the first delivery reserved before any Mission existed, and its code commits one Mission recording that event", async () => {
    const flow = await open(await push(await requestObject()));
    const before = reservedEvents();
    const missions = missionCount();

    const first = await flow.decide();
    expect(first.status, await first.clone().text()).toBe(303);
    const reserved = reservedSince(before);
    expect(reserved).toHaveLength(1);
    // Reserved by the decision, before anything commits: no Mission yet.
    expect(missionCount()).toBe(missions);

    const repeated = await flow.decide();
    expect(repeated.status, await repeated.clone().text()).toBe(303);
    expect(reservedSince(before), "the repeated delivery named another approval event").toEqual(reserved);
    expect(missionCount()).toBe(missions);

    const { code } = await flow.outcome(repeated);
    expect(code).toEqual(expect.any(String));
    const missionId = await redeem(code as string);
    expect(eventOf(missionId), "the Mission records an approval event no delivery reserved").toBe(reserved[0]);
    expect(missionCount()).toBe(missions + 1);
  });

  it("two concurrent deliveries of one decision on one interaction reserve one approval event, and the code commits one Mission recording it", async () => {
    const flow = await open(await push(await requestObject()));
    const before = reservedEvents();
    const missions = missionCount();

    const [a, b] = await Promise.all([flow.decide(), flow.decide()]);
    expect([a.status, b.status]).toEqual([303, 303]);
    const reserved = reservedSince(before);
    expect(reserved, "the concurrent deliveries named different approval events").toHaveLength(1);
    expect(missionCount()).toBe(missions);

    const { code } = await flow.outcome(a);
    expect(code).toEqual(expect.any(String));
    const missionId = await redeem(code as string);
    expect(eventOf(missionId), "the Mission records an approval event no delivery reserved").toBe(reserved[0]);
    expect(missionCount()).toBe(missions + 1);
  });
});

describe("approval_event_id is bound to the approval interaction, never to a request_uri or a value the client supplies, on the Mission Record configuration (@spec commitments#approval-event, #2095)", () => {
  it("the identical Request Object, state included, pushed twice opens two interactions that hold two approval events, and each commits its own Mission recording its own event, which contains neither the request_uri nor the state", async () => {
    const state = "client-chosen-state-0123456789";
    const request = await requestObject({ state });
    const missions = missionCount();
    const approvals: Array<{ requestUri: string; event: string; missionId: string }> = [];
    for (const requestUri of [await push(request), await push(request)]) {
      const flow = await open(requestUri);
      const before = reservedEvents();
      const decided = await flow.decide();
      expect(decided.status, await decided.clone().text()).toBe(303);
      const reserved = reservedSince(before);
      expect(reserved).toHaveLength(1);
      const { code } = await flow.outcome(decided);
      expect(code).toEqual(expect.any(String));
      approvals.push({ requestUri, event: reserved[0] as string, missionId: await redeem(code as string) });
    }
    const [one, two] = approvals as [(typeof approvals)[0], (typeof approvals)[0]];
    expect(one.requestUri).not.toBe(two.requestUri);
    expect(one.event).not.toBe(two.event);
    expect(one.missionId).not.toBe(two.missionId);
    expect(missionCount()).toBe(missions + 2);
    for (const approval of approvals) {
      expect(eventOf(approval.missionId)).toBe(approval.event);
      for (const pushed of approvals) {
        expect(approval.event).not.toContain(pushed.requestUri);
        expect(approval.event).not.toContain(pushed.requestUri.split(":").pop() as string);
      }
      expect(approval.event).not.toContain(state);
    }
  });

  it("one request_uri opened twice starts two interactions that hold two approval events, neither containing the request_uri, so a decision on the second is not taken for a repeat of the first", async () => {
    const requestUri = await push(await requestObject());
    const missions = missionCount();
    const first = await open(requestUri);
    const second = await open(requestUri);

    const before = reservedEvents();
    const decidedFirst = await first.decide();
    expect(decidedFirst.status, await decidedFirst.clone().text()).toBe(303);
    const [firstEvent] = reservedSince(before);
    const decidedSecond = await second.decide();
    expect(decidedSecond.status, await decidedSecond.clone().text()).toBe(303);
    const reserved = reservedSince(before);
    expect(reserved).toHaveLength(2);
    const secondEvent = reserved.find((e) => e !== firstEvent);
    expect(secondEvent).toEqual(expect.any(String));
    for (const event of reserved) {
      expect(event).not.toContain(requestUri);
      expect(event).not.toContain(requestUri.split(":").pop() as string);
    }

    // The first interaction's code commits a Mission recording its own event.
    const { code } = await first.outcome(decidedFirst);
    expect(code).toEqual(expect.any(String));
    const missionId = await redeem(code as string);
    expect(eventOf(missionId)).toBe(firstEvent);
    expect(missionCount()).toBe(missions + 1);

    // The second interaction yields no code once the first has completed on the one request_uri, so
    // that request_uri commits no second Mission.
    const secondOutcome = await second.outcome(decidedSecond);
    expect(secondOutcome, JSON.stringify(secondOutcome)).toEqual({ code: null, error: "invalid_request_uri" });
    expect(missionCount()).toBe(missions + 1);
  });
});
