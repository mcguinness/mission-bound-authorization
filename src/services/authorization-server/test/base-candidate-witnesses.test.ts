/**
 * @spec mission-base#gating, mission-base#mission-claim, mission-base#approval,
 * mission-base#subset, mission-base#governed, mission-base#management,
 * mission-base#disclosure (#2095): witnesses for base requirements on the
 * candidate configuration, the Mission Record configuration with an empty
 * capability set and no headless adjudication. Bob approves for Alice in his
 * browser approval session; the session is the one the trusted login records.
 *
 * Each witness reads what the row observes on the wire or in the record:
 * issuance under a Mission that is not active, the release fence after an
 * acknowledged revocation, the JWT access token's lifetime and `exp`, the
 * Approved Authority against the request, the deadline an approval records,
 * the three conditions on issued entries, the Mission-governed resource rule,
 * the Mission Record endpoint's credentials and grants, and where a Mission
 * member is and is not sent. One group runs on the issuance-only assembly,
 * the other configuration that advertises the base, where an exhausted
 * derivation limit is a refusal because of a Mission that continues.
 *
 * The file runs on a controlled clock (D1091). The witnesses that move the
 * clock forward run last.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE, TOPOLOGY } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ApprovalSessionStore,
  type AuthorityEntry,
  buildAuthorizationServer,
  type BuiltAs,
  governedResourceRefusal,
  type ProviderCapability,
} from "../src/index.js";
import { browserApprovalHeaders, renderedRevision } from "./approval-fixture.js";
import { commitAtNextIssue, expectFenceRefusal, type FenceInjection } from "./release-fence.helper.js";

/** Classified Mission-governed by the shipped deployment policy. */
const PAYMENTS = CANONICAL_RESOURCE;
/** A second mapped resource, not governed. */
const LEDGER = TOPOLOGY.resources.saas;
/** Not governed and not classified: an ordinary token for it is issued. */
const REPORTS = TOPOLOGY.resources.plainRs;
const CLIENT = "ap-agent";
/** Registered, and absent from the Mission Record endpoint's client grants. */
const UNLISTED = "governed-agent";
/** Registered, and not the client of any Mission here. */
const OTHER = "ledger-reconciler";
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "base-candidate-witnesses-verifier-0123456789-0123456789";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const INTENT_EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SESSIONS = new ApprovalSessionStore();
const OPERATOR = { id: "stop", secret: crypto.randomUUID() };
/** The candidate: no optional capability. */
const NO_CAPABILITIES = new Set<ProviderCapability>();

const READ = [
  { type: "mission_resource_access", resource: PAYMENTS, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
];
const LEDGER_READ = [
  { type: "mission_resource_access", resource: LEDGER, actions: ["ledger:vendor.read"], constraints: { vendors: ["acme"] } },
];
/** The acceptance window the base sets for a JWT access token under a Mission (300 seconds). */
const ACCEPTANCE_WINDOW_S = 300;

type Json = Record<string, unknown>;
type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Reply = { status: number; body: Json };

let as: BuiltAs;
let server: Server;
let issuer = "";
let records = "";
const signers = new Map<string, { key: CryptoKey; kid: string }>();

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  records = `${issuer}/missions`;
  as = await buildAuthorizationServer({
    issuer,
    capabilities: NO_CAPABILITIES,
    approvalSessions: SESSIONS,
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"] }],
      operators: [{ ...OPERATOR, owners: [CLIENT, UNLISTED] }],
    },
  });
  server.on("request", as.provider.callback());
  signers.set(CLIENT, { key: (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey, kid: "ap-agent-auth" });
  signers.set(UNLISTED, { key: (await importJWK(as.governedClientJwk as never, "ES256")) as CryptoKey, kid: "governed-agent-auth" });
  signers.set(OTHER, { key: (await importJWK(as.ledgerReconcilerClientJwk as never, "ES256")) as CryptoKey, kid: "ledger-reconciler-auth" });
});

afterEach(() => {
  vi.restoreAllMocks();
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

const challenge = async () =>
  Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");

/** A pushed authorization request as `client`; `resource` may repeat. */
async function push(client: string, params: [string, string][]): Promise<Reply> {
  const form = new URLSearchParams([
    ["client_id", client],
    ["response_type", "code"],
    ["redirect_uri", REDIRECT_URI],
    ["code_challenge", await challenge()],
    ["code_challenge_method", "S256"],
    ["login_hint", "alice"],
    ...params,
    ["client_assertion", await assertion(client)],
    ["client_assertion_type", JWT_BEARER],
  ]);
  const res = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

/** A Mission request's parameters: the Intent, the lifetime, the proposal and the resources. */
function missionRequest(
  opts: { resources?: string[]; lifetime?: number; proposal?: unknown[]; goal?: string; derivationLimit?: number } = {},
): [string, string][] {
  const resources = opts.resources ?? [PAYMENTS];
  return [
    ...resources.map((r): [string, string] => ["resource", r]),
    ["mission_expires_in", String(opts.lifetime ?? 3600)],
    [
      "mission_intent",
      JSON.stringify({
        intent: {
          goal: opts.goal ?? "Read Acme invoices",
          target_resources: resources,
          expires_at: INTENT_EXPIRES_AT,
          ...(opts.derivationLimit !== undefined ? { requested_derivation_limit: opts.derivationLimit } : {}),
        },
      }),
    ],
    ["authorization_details", JSON.stringify(opts.proposal ?? READ)],
  ];
}

type Interaction = { uid: string; jar: Map<string, string>; headers: Record<string, string> };

const cookieOf = (jar: Map<string, string>) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
const keep = (jar: Map<string, string>, res: Response) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
};

/** Redeem the request_uri at the authorization endpoint and open Bob's approval session for `subject`, Alice unless named. */
async function interact(client: string, requestUri: string, subject = "alice"): Promise<Interaction> {
  const jar = new Map<string, string>();
  const res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: client, request_uri: requestUri })}`, { redirect: "manual" });
  keep(jar, res);
  const location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const session = browserApprovalHeaders(
    SESSIONS,
    uid,
    { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000), subject },
    cookieOf(jar),
  );
  return { uid, jar, headers: { ...session, "content-type": "application/json" } };
}

/** The approval page rendered to Bob: its HTML and its render revision. */
async function render(at: Interaction): Promise<{ html: string; revision: string }> {
  const { "content-type": _type, ...headers } = at.headers;
  const res = await fetch(`${issuer}/interaction/${at.uid}`, { headers });
  const html = await res.text();
  expect(res.status, html.slice(0, 300)).toBe(200);
  return { html, revision: res.headers.get("x-approval-render-revision") as string };
}

/** Bob's approval naming `revision`: the decision's reply, and the code once the resume answers. */
async function decide(at: Interaction, revision: string): Promise<{ status: number; body: string; code?: string }> {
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
  const code = new URL(location).searchParams.get("code");
  return { status, body, ...(code ? { code } : {}) };
}

type Approved = { uid: string; code: string; missionId: string };

/** Push, render and approve a Mission request as `client` for `subject`: the Mission and its authorization code. */
async function approved(client: string, params: [string, string][] = missionRequest(), subject = "alice"): Promise<Approved> {
  const pushed = await push(client, params);
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  const at = await interact(client, String(pushed.body.request_uri), subject);
  const decided = await decide(at, await renderedRevision(issuer, at.uid, at.headers));
  expect(decided.status, decided.body).toBe(303);
  const record = as.kernel.findByApprovalEvent(`apev_${at.uid}`);
  expect(record?.state).toBe("active");
  return { uid: at.uid, code: decided.code as string, missionId: record?.id as string };
}

const newKeys = async (): Promise<Keys> => (await generateKeyPair("ES256", { extractable: true })) as Keys;

/** One token request as `client` under a DPoP proof of `keys`, sent once. */
async function token(client: string, keys: Keys, params: [string, string][]): Promise<Reply> {
  const htu = `${issuer}/token`;
  const res = await fetch(htu, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      dpop: await new SignJWT({ htu, htm: "POST" })
        .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
        .setIssuedAt()
        .setJti(crypto.randomUUID())
        .sign(keys.privateKey),
    },
    body: new URLSearchParams([...params, ["client_assertion", await assertion(client)], ["client_assertion_type", JWT_BEARER]]).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

const codeParams = (code: string, resource?: string, details?: unknown[], verifier = VERIFIER): [string, string][] => [
  ["grant_type", "authorization_code"],
  ["code", code],
  ["redirect_uri", REDIRECT_URI],
  ["code_verifier", verifier],
  ...(resource ? [["resource", resource] as [string, string]] : []),
  ...(details ? [["authorization_details", JSON.stringify(details)] as [string, string]] : []),
];

const refreshParams = (refreshToken: string, resource?: string, details?: unknown[]): [string, string][] => [
  ["grant_type", "refresh_token"],
  ["refresh_token", refreshToken],
  ...(resource ? [["resource", resource] as [string, string]] : []),
  ...(details ? [["authorization_details", JSON.stringify(details)] as [string, string]] : []),
];

type Issued = Approved & { keys: Keys; accessToken: string; refreshToken: string; response: Json };

/** An approved Mission's first tokens, for `resource`. */
async function issued(params: [string, string][] = missionRequest(), resource = PAYMENTS): Promise<Issued> {
  const mission = await approved(CLIENT, params);
  const keys = await newKeys();
  const first = await token(CLIENT, keys, codeParams(mission.code, resource));
  expect(first.status, JSON.stringify(first.body)).toBe(200);
  return { ...mission, keys, accessToken: String(first.body.access_token), refreshToken: String(first.body.refresh_token), response: first.body };
}

const basic = () => `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`;

/** The operator's DELETE at the Mission Record endpoint. */
const operatorDelete = (missionId: string) =>
  fetch(`${records}/${encodeURIComponent(missionId)}`, { method: "DELETE", headers: { authorization: basic() } });

type GrantModel = { find: (...args: unknown[]) => Promise<unknown> };

/** The operator's DELETE while grant storage fails, so its cleanup leaves the Mission's grant in place. */
async function deleteLeavingGrant(missionId: string): Promise<number> {
  const grants = as.provider.Grant as unknown as GrantModel;
  const find = grants.find;
  grants.find = async () => {
    throw new Error("grant storage unavailable");
  };
  try {
    return (await operatorDelete(missionId)).status;
  } finally {
    grants.find = find;
  }
}

/** The token members a refusal never carries. */
const TOKEN_MEMBERS = ["access_token", "refresh_token", "token_type", "expires_in", "id_token", "authorization_details"];
const expectNoToken = (reply: Reply) => {
  for (const member of TOKEN_MEMBERS) expect(Object.hasOwn(reply.body, member), `${member} in ${JSON.stringify(reply.body)}`).toBe(false);
};
/** Every member of a token error response whose name starts with `mission`. */
const missionMembers = (body: Json) => Object.keys(body).filter((k) => k.startsWith("mission"));

const missionCount = () => as.kernel.allMissions().length;

describe("issuance under a Mission that is not active, on the candidate configuration (@spec mission-base#gating, #2095)", () => {
  it("a code granted two resources and redeemed naming none is refused invalid_target with no Mission member while its Mission is active, since no one audience resolves, leaving the Mission and the code as they were; once an operator DELETE has ended the Mission it is refused invalid_grant with mission_error revoked and consumed, so presented again it is refused bare (@spec mission-base#gating, #2095)", async () => {
    const mission = await approved(CLIENT, missionRequest({ resources: [PAYMENTS, LEDGER], proposal: [...READ, ...LEDGER_READ] }));
    const before = as.kernel.get(mission.missionId);
    const keys = await newKeys();
    const active = await token(CLIENT, keys, codeParams(mission.code));
    expect(active.status, JSON.stringify(active.body)).toBe(400);
    expect(active.body.error).toBe("invalid_target");
    expect(missionMembers(active.body)).toEqual([]);
    expectNoToken(active);
    const after = as.kernel.get(mission.missionId);
    expect(after?.state).toBe("active");
    expect(after?.version).toBe(before?.version);
    expect((await operatorDelete(mission.missionId)).status).toBe(204);
    // The refusal above left the code unspent: a spent code is refused bare.
    const ended = await token(CLIENT, keys, codeParams(mission.code));
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
    expectNoToken(ended);
    const again = await token(CLIENT, keys, codeParams(mission.code));
    expect(again.status, JSON.stringify(again.body)).toBe(400);
    expect(again.body.error).toBe("invalid_grant");
    expect(missionMembers(again.body)).toEqual([]);
    expectNoToken(again);
    expect(as.kernel.get(mission.missionId)?.termination?.reason).toBe("revoked");
  });

  it("a code whose Mission an operator DELETE ended redeems no access token, whether the DELETE removed the Mission's grant or a failed cleanup left the grant in place, where a code under an active Mission redeems (@spec mission-base#gating, #2095)", async () => {
    const control = await approved(CLIENT);
    const delivered = await token(CLIENT, await newKeys(), codeParams(control.code, PAYMENTS));
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);

    // The DELETE ends the Mission and removes its grant.
    const removed = await approved(CLIENT);
    expect((await operatorDelete(removed.missionId)).status).toBe(204);
    expect(as.kernel.get(removed.missionId)?.termination?.reason).toBe("revoked");
    const afterRemoval = await token(CLIENT, await newKeys(), codeParams(removed.code, PAYMENTS));
    expect(afterRemoval.status, JSON.stringify(afterRemoval.body)).toBe(400);
    expect(afterRemoval.body.error).toBe("invalid_grant");
    expectNoToken(afterRemoval);

    // The DELETE ends the Mission and its cleanup fails: the grant remains, so
    // only the Mission's state refuses the code.
    const kept = await approved(CLIENT);
    const grantId = as.kernel.get(kept.missionId)?.grant_id as string;
    expect(await deleteLeavingGrant(kept.missionId)).toBe(204);
    expect(await as.provider.Grant.find(grantId)).toBeDefined();
    const afterEnding = await token(CLIENT, await newKeys(), codeParams(kept.code, PAYMENTS));
    expect(afterEnding.status, JSON.stringify(afterEnding.body)).toBe(400);
    expect(afterEnding.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
    expectNoToken(afterEnding);
  });
});

describe("the release fence after an acknowledged revocation, on the candidate configuration (@spec mission-base#gating, #2095)", () => {
  let injection: FenceInjection | undefined;
  afterEach(() => {
    injection?.disarm();
    injection = undefined;
  });

  it("code exchange: a revocation committed after the save-time gate and the signature is refused at release, invalid_grant with mission_error revoked and no token member, where the same exchange without it delivers (@spec mission-base#gating, #2095)", async () => {
    const control = await approved(CLIENT);
    const delivered = await token(CLIENT, await newKeys(), codeParams(control.code, PAYMENTS));
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    expect(typeof delivered.body.access_token).toBe("string");

    const mission = await approved(CLIENT);
    injection = commitAtNextIssue(as, "revoke");
    const res = await token(CLIENT, await newKeys(), codeParams(mission.code, PAYMENTS));
    expect(injection.missionId()).toBe(mission.missionId);
    expectFenceRefusal(res, "invalid_grant");
    expect(as.kernel.get(mission.missionId)?.termination?.reason).toBe("revoked");
  });

  it("refresh: a revocation committed after the save-time gate and the signature is refused at release, invalid_grant with mission_error revoked and no token member, where the same refresh without it delivers (@spec mission-base#gating, #2095)", async () => {
    const control = await issued();
    const delivered = await token(CLIENT, control.keys, refreshParams(control.refreshToken));
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    expect(typeof delivered.body.access_token).toBe("string");

    const mission = await issued();
    injection = commitAtNextIssue(as, "revoke");
    const res = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken));
    expect(injection.missionId()).toBe(mission.missionId);
    expectFenceRefusal(res, "invalid_grant");
    expect(as.kernel.get(mission.missionId)?.termination?.reason).toBe("revoked");
  });

  it("a revocation is acknowledged when the operator's DELETE commits it: a refresh released after the commit is refused invalid_grant with mission_error revoked though the DELETE's reply never reaches its caller, and the next refresh is refused too (@spec mission-base#gating, #2095)", async () => {
    const mission = await issued();
    const grants = as.provider.Grant as unknown as GrantModel;
    const find = grants.find;
    let atCleanup: () => void = () => undefined;
    const reachedCleanup = new Promise<void>((resolve) => {
      atCleanup = resolve;
    });
    let finishCleanup: (value: unknown) => void = () => undefined;
    const cleanupHeld = new Promise((resolve) => {
      finishCleanup = resolve;
    });
    const caller = new AbortController();
    let deleteReply: Promise<string> = Promise.resolve("not sent");
    const drain = as.kernel.drainLifecycleOutbox.bind(as.kernel);
    let sent = false;
    // While the refresh's request-path drain runs (after its save-time gate,
    // before its release), the operator's DELETE runs up to its grant cleanup,
    // which the DELETE reaches after its commit and before its reply. The
    // cleanup is held there and the caller drops the connection, so the reply
    // is never delivered.
    vi.spyOn(as.kernel, "drainLifecycleOutbox").mockImplementation(async () => {
      if (!sent) {
        sent = true;
        grants.find = async () => {
          grants.find = find;
          atCleanup();
          return cleanupHeld;
        };
        deleteReply = fetch(`${records}/${mission.missionId}`, {
          method: "DELETE",
          headers: { authorization: basic() },
          signal: caller.signal,
        }).then(
          (res) => `answered ${res.status}`,
          (e: Error) => `lost: ${e.name}`,
        );
        await reachedCleanup;
        caller.abort();
      }
      return drain();
    });
    try {
      const res = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken));
      expect(sent).toBe(true);
      expectFenceRefusal(res, "invalid_grant");
      expect(await deleteReply).toBe("lost: AbortError");
      expect(as.kernel.get(mission.missionId)?.termination?.reason).toBe("revoked");
      const next = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken));
      expect(next.status, JSON.stringify(next.body)).toBe(400);
      expect(next.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
      expectNoToken(next);
    } finally {
      grants.find = find;
      finishCleanup(undefined);
    }
  });
});

describe("the JWT access token's lifetime and exp under a Mission, on the candidate configuration (@spec mission-base#mission-claim, #2095)", () => {
  it("each JWT access token from the code and from refresh has a lifetime, exp minus iat, no longer than the 300-second acceptance window, under a Mission of an hour (@spec mission-base#mission-claim, #2095)", async () => {
    const mission = await issued(missionRequest({ lifetime: 3600 }));
    const record = as.kernel.get(mission.missionId);
    // The Mission outlasts the window, so only the window bounds the lifetime.
    expect(Date.parse(record?.expires_at as string) - Date.now()).toBeGreaterThan(ACCEPTANCE_WINDOW_S * 1000);
    const refreshed = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken));
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    for (const response of [mission.response, refreshed.body]) {
      const claims = decodeJwt(String(response.access_token));
      expect((claims.mission as Json).id).toBe(mission.missionId);
      const lifetime = (claims.exp as number) - (claims.iat as number);
      expect(lifetime).toBeGreaterThan(0);
      expect(lifetime).toBeLessThanOrEqual(ACCEPTANCE_WINDOW_S);
      expect(response.expires_in as number).toBeLessThanOrEqual(ACCEPTANCE_WINDOW_S);
    }
  });

  it("each JWT access token from the code and from refresh under a 120-second Mission expires no later than the Mission's expires_at, its lifetime cut below the window to reach it (@spec mission-base#mission-claim, #2095)", async () => {
    const mission = await issued(missionRequest({ lifetime: 120 }));
    const expiresAt = Math.floor(Date.parse(as.kernel.get(mission.missionId)?.expires_at as string) / 1000);
    const refreshed = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken));
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    for (const response of [mission.response, refreshed.body]) {
      const claims = decodeJwt(String(response.access_token));
      expect((claims.mission as Json).id).toBe(mission.missionId);
      expect(claims.exp as number).toBeLessThanOrEqual(expiresAt);
      // The Mission's end, not the window, set exp.
      expect(claims.exp as number).toBeGreaterThanOrEqual(expiresAt - 1);
      expect((claims.exp as number) - (claims.iat as number)).toBeLessThan(ACCEPTANCE_WINDOW_S);
    }
  });
});

describe("the Approved Authority against the request, on the candidate configuration (@spec mission-base#approval, #2095)", () => {
  /**
   * Two requested entries the policy ceiling narrows: the read entry names
   * two vendors where the ceiling allows one, and the payment entry asks a
   * 900.00 cap where the ceiling allows 500.00. Each ceiling entry also
   * allows actions the request does not ask for.
   */
  const REQUESTED = [
    {
      type: "mission_resource_access",
      resource: PAYMENTS,
      actions: ["payments:invoice.list", "payments:invoice.read"],
      constraints: { vendors: ["acme", "globex"] },
    },
    {
      type: "mission_resource_access",
      resource: PAYMENTS,
      actions: ["payments:payment.execute"],
      constraints: { max_amount: { amount: "900.00", currency: "USD" }, vendors: ["acme", "globex"] },
    },
  ];
  const amount = (entry: { constraints?: { max_amount?: { amount: string } } }) => Number(entry.constraints?.max_amount?.amount);

  it("each recorded entry of a narrowed proposal has the type of one requested entry and grants no more than it, and two requested entries are recorded as two entries, never combined (@spec mission-base#approval, #2095)", async () => {
    const mission = await approved(CLIENT, missionRequest({ proposal: REQUESTED }));
    const recorded = as.kernel.get(mission.missionId)?.authority_set as AuthorityEntry[];
    // Two requested entries, two recorded entries: neither is merged into the other.
    expect(recorded).toHaveLength(REQUESTED.length);
    recorded.forEach((entry, i) => {
      const requested = REQUESTED[i] as (typeof REQUESTED)[number];
      expect(entry.type).toBe(requested.type);
      expect(entry.resource).toBe(requested.resource);
      // No action beyond the requested entry's own, so none of the ceiling's
      // other actions and none of the other requested entry's.
      for (const action of entry.actions) expect(requested.actions).toContain(action);
      for (const vendor of entry.constraints?.vendors ?? ["unbounded"]) expect(requested.constraints.vendors).toContain(vendor);
      if ("max_amount" in requested.constraints) {
        expect(entry.constraints?.max_amount?.currency).toBe(requested.constraints.max_amount.currency);
        expect(amount(entry)).toBeLessThanOrEqual(amount(requested));
      }
    });
    // The ceiling narrowed each entry: one vendor, and the 500.00 cap.
    expect(recorded[0]?.constraints?.vendors).toEqual(["acme"]);
    expect(recorded[1]?.constraints?.vendors).toEqual(["acme"]);
    expect(recorded[1]?.constraints?.max_amount).toEqual({ amount: "500.00", currency: "USD" });
  });
});

describe("the conditions on each issued entry, on the candidate configuration (@spec mission-base#subset, #2095)", () => {
  it("of entries approved for two resources, a token for one carries only the entries for that resource, each within the Approved Authority and within the request (@spec mission-base#subset, #2095)", async () => {
    const mission = await issued(missionRequest({ resources: [PAYMENTS, LEDGER], proposal: [...READ, ...LEDGER_READ] }));
    const recorded = as.kernel.get(mission.missionId)?.authority_set as AuthorityEntry[];
    expect(recorded.map((e) => e.resource)).toEqual([PAYMENTS, LEDGER]);
    const forResource = (resource: string) => recorded.filter((e) => e.resource === resource);

    const refreshed = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken, LEDGER));
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    // A refresh naming the entry it asks for: within the request.
    const named = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken, LEDGER, LEDGER_READ));
    expect(named.status, JSON.stringify(named.body)).toBe(200);
    for (const [response, audience] of [
      [mission.response, PAYMENTS],
      [refreshed.body, LEDGER],
      [named.body, LEDGER],
    ] as const) {
      const claims = decodeJwt(String(response.access_token));
      expect(claims.aud).toBe(audience);
      const carried = claims.authorization_details as AuthorityEntry[];
      // Applies to every audience of the token, and is within the bound: the
      // recorded entries for this audience, and no other.
      expect(carried).toEqual(forResource(audience));
      expect(response.authorization_details).toEqual(carried);
    }
    const namedCarried = decodeJwt(String(named.body.access_token)).authorization_details as AuthorityEntry[];
    expect(namedCarried.map(({ type, resource, actions, constraints }) => ({ type, resource, actions, constraints }))).toEqual(LEDGER_READ);
  });

  it("refuses invalid_authorization_details, at code redemption and at refresh, a requested entry its type cannot compare: a member the type does not define, and a cap in a currency the approved cap does not use (@spec mission-base#subset, #2095)", async () => {
    const PAY = [
      {
        type: "mission_resource_access",
        resource: PAYMENTS,
        actions: ["payments:payment.execute"],
        constraints: { vendors: ["acme"], max_amount: { amount: "100.00", currency: "USD" } },
      },
    ];
    const undefinedMember = [{ ...PAY[0], purpose_code: "invoices" }];
    const otherCurrency = [{ ...PAY[0], constraints: { vendors: ["acme"], max_amount: { amount: "1.00", currency: "EUR" } } }];
    const mission = await approved(CLIENT, missionRequest({ proposal: PAY }));
    const keys = await newKeys();
    for (const details of [undefinedMember, otherCurrency]) {
      const refused = await token(CLIENT, keys, codeParams(mission.code, PAYMENTS, details));
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error, JSON.stringify(details)).toBe("invalid_authorization_details");
      expectNoToken(refused);
    }
    const first = await token(CLIENT, keys, codeParams(mission.code, PAYMENTS));
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    for (const details of [undefinedMember, otherCurrency]) {
      const refused = await token(CLIENT, keys, refreshParams(String(first.body.refresh_token), PAYMENTS, details));
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error, JSON.stringify(details)).toBe("invalid_authorization_details");
      expectNoToken(refused);
    }
  });
});

/** An ordinary code, under a provider grant this AS never bound to a Mission, as the session's ordinary grant issues one. */
async function ordinaryCode(resource: string | string[]): Promise<string> {
  const grant = new as.provider.Grant({ accountId: "alice", clientId: CLIENT });
  grant.addOIDCScope("openid");
  const grantId = await grant.save();
  const code = new as.provider.AuthorizationCode({
    client: await as.provider.Client.find(CLIENT),
    accountId: "alice",
    grantId,
    redirectUri: REDIRECT_URI,
    scope: "openid",
    codeChallenge: await challenge(),
    codeChallengeMethod: "S256",
    resource,
    expiresWithSession: false,
    authTime: Math.floor(Date.now() / 1000),
  } as never);
  return code.save();
}

/** An ordinary token's response: issued, for `audience`, with no Mission. */
function expectOrdinary(reply: Reply, audience: string): void {
  expect(reply.status, JSON.stringify(reply.body)).toBe(200);
  const claims = decodeJwt(String(reply.body.access_token));
  expect(claims.aud).toBe(audience);
  expect(claims).not.toHaveProperty("mission");
  expect(missionMembers(reply.body)).toEqual([]);
}

/** The Mission-governed resource refusal: invalid_target, no token. */
function expectGovernedRefusal(reply: Reply): void {
  expect(reply.status, JSON.stringify(reply.body)).toBe(400);
  expect(reply.body.error).toBe("invalid_target");
  expect(reply.body.error_description).toBe(governedResourceRefusal(PAYMENTS));
  expectNoToken(reply);
}

describe("a Mission-governed resource outside a Mission, on the candidate configuration (@spec mission-base#governed, #2095)", () => {
  it("issues no token for the Mission-governed payments resource outside a Mission: an ordinary code naming it or granted it, an ordinary refresh naming it, and client credentials naming it are refused invalid_target (@spec mission-base#governed, #2095)", async () => {
    const keys = await newKeys();
    expectGovernedRefusal(await token(CLIENT, keys, codeParams(await ordinaryCode(PAYMENTS), PAYMENTS)));
    // No resource named: the code's granted resource is the audience.
    expectGovernedRefusal(await token(CLIENT, keys, codeParams(await ordinaryCode(PAYMENTS))));
    const first = await token(CLIENT, keys, codeParams(await ordinaryCode([REPORTS, PAYMENTS]), REPORTS));
    expectOrdinary(first, REPORTS);
    expectGovernedRefusal(await token(CLIENT, keys, refreshParams(String(first.body.refresh_token), PAYMENTS)));
    // Client credentials, the candidate's one other grant, issues only Mission Record endpoint tokens.
    const res = await fetch(`${issuer}/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "client_credentials",
        resource: PAYMENTS,
        client_assertion: await assertion(CLIENT),
        client_assertion_type: JWT_BEARER,
      }),
    });
    const credentials = { status: res.status, body: (await res.json()) as Json };
    expect(credentials.status, JSON.stringify(credentials.body)).toBe(400);
    expect(credentials.body.error).toBe("invalid_target");
    expectNoToken(credentials);
  });
});

/** A request to the Mission Record endpoint carrying each of `authorizations` as its own Authorization field. */
function recordRequest(method: "GET" | "DELETE", missionId: string, authorizations: string[]): Promise<{ status: number; text: string }> {
  const url = new URL(`${records}/${encodeURIComponent(missionId)}`);
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: url.hostname, port: url.port, path: url.pathname, method, headers: ["host", url.host, ...authorizations.flatMap((a) => ["authorization", a])] },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          text += chunk;
        });
        res.on("end", () => resolve({ status: res.statusCode as number, text }));
      },
    );
    req.on("error", reject);
    req.end();
  });
}

/** A client's client-credentials token for the Mission Record endpoint. */
async function recordToken(client: string, scope: string): Promise<Reply> {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: records,
      scope,
      client_assertion: await assertion(client),
      client_assertion_type: JWT_BEARER,
    }),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

describe("the Mission Record endpoint's credentials and grants, on the candidate configuration (@spec mission-base#management, #2095)", () => {
  it("refuses with HTTP 400 and a body that is the invalid_request error alone a read and a DELETE carrying both an access token and the operator's client authentication, as two fields or one, leaving the Mission active, where each credential alone is served (@spec mission-base#management, #2095)", async () => {
    const mission = await approved(CLIENT);
    const read = await recordToken(CLIENT, "mission:read");
    const end = await recordToken(CLIENT, "mission:end");
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    expect(end.status, JSON.stringify(end.body)).toBe(200);
    const bearerRead = `Bearer ${String(read.body.access_token)}`;
    const bearerEnd = `Bearer ${String(end.body.access_token)}`;
    const version = as.kernel.get(mission.missionId)?.version;
    for (const [method, bearer] of [
      ["GET", bearerRead],
      ["DELETE", bearerEnd],
    ] as const) {
      for (const authorizations of [[bearer, basic()], [basic(), bearer], [`${bearer}, ${basic()}`]]) {
        const refused = await recordRequest(method, mission.missionId, authorizations);
        expect(refused.status, `${method} ${refused.text}`).toBe(400);
        expect(JSON.parse(refused.text), method).toStrictEqual({ error: "invalid_request" });
      }
    }
    expect(as.kernel.get(mission.missionId)).toMatchObject({ state: "active", version });
    // Each credential alone is served.
    const alone = await recordRequest("GET", mission.missionId, [bearerRead]);
    expect(alone.status, alone.text).toBe(200);
    expect(JSON.parse(alone.text)).toMatchObject({ id: mission.missionId, state: "active" });
    expect((await recordRequest("DELETE", mission.missionId, [basic()])).status).toBe(204);
    expect(as.kernel.get(mission.missionId)?.termination?.reason).toBe("revoked");
  });

  it("issues no Mission Record endpoint token to a registered client without a client-wide grant, even for its own Mission, where a client with a grant receives one (@spec mission-base#management, #2095)", async () => {
    // The organizational source this client draws on, approved by Bob.
    const own = await approved(UNLISTED, missionRequest(), "acme-accounts-payable");
    expect(as.kernel.get(own.missionId)?.client_id).toBe(UNLISTED);
    for (const scope of ["mission:read", "mission:end"]) {
      const refused = await recordToken(UNLISTED, scope);
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      // Refused at the grant type (no client-wide grant registers it) or at
      // the resource (no client-wide grant names the client).
      expect(["invalid_request", "invalid_target"]).toContain(refused.body.error);
      expectNoToken(refused);
      const granted = await recordToken(CLIENT, scope);
      expect(granted.status, JSON.stringify(granted.body)).toBe(200);
    }
    expect(as.kernel.get(own.missionId)?.state).toBe("active");
  });
});

describe("Mission members on token error responses, on the candidate configuration (@spec mission-base#disclosure, mission-base#gating, #2095)", () => {
  it("under an ended Mission, another registered client presenting the Mission's refresh token or code, and a refresh token the server does not know, receive no Mission member, where the Mission's own client receives mission_error (@spec mission-base#disclosure, #2095)", async () => {
    const mission = await issued();
    const pending = await approved(CLIENT);
    for (const id of [mission.missionId, pending.missionId]) expect(await deleteLeavingGrant(id)).toBe(204);
    const own = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken));
    expect(own.status, JSON.stringify(own.body)).toBe(400);
    expect(own.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
    for (const refused of [
      await token(OTHER, mission.keys, refreshParams(mission.refreshToken)),
      await token(OTHER, await newKeys(), codeParams(pending.code, PAYMENTS)),
      await token(CLIENT, mission.keys, refreshParams(`${mission.refreshToken}x`)),
    ]) {
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error).toBe("invalid_grant");
      expect(missionMembers(refused.body), JSON.stringify(refused.body)).toEqual([]);
      expectNoToken(refused);
    }
  });

  it("under an active Mission, adds no mission_error to a wrong PKCE verifier, an invalid_authorization_details refusal at code redemption and at refresh, or another client presenting the refresh token (@spec mission-base#gating, #2095)", async () => {
    const BEYOND = [{ type: "mission_resource_access", resource: PAYMENTS, actions: ["payments:remittance.send"], constraints: { vendors: ["acme"] } }];
    const pkce = await approved(CLIENT);
    const rar = await approved(CLIENT);
    const lineage = await issued();
    const refusals: Array<[string, string, () => Promise<Reply>]> = [
      [pkce.missionId, "invalid_grant", async () => token(CLIENT, await newKeys(), codeParams(pkce.code, PAYMENTS, undefined, `${VERIFIER}-wrong`))],
      [rar.missionId, "invalid_authorization_details", async () => token(CLIENT, await newKeys(), codeParams(rar.code, PAYMENTS, BEYOND))],
      [lineage.missionId, "invalid_authorization_details", () => token(CLIENT, lineage.keys, refreshParams(lineage.refreshToken, PAYMENTS, BEYOND))],
      [lineage.missionId, "invalid_grant", () => token(OTHER, lineage.keys, refreshParams(lineage.refreshToken))],
    ];
    for (const [missionId, error, send] of refusals) {
      expect(as.kernel.get(missionId)?.state).toBe("active");
      const refused = await send();
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error).toBe(error);
      expect(refused.body, JSON.stringify(refused.body)).not.toHaveProperty("mission_error");
      expect(refused.body).not.toHaveProperty("mission_refusal");
      expectNoToken(refused);
      expect(as.kernel.get(missionId)?.state).toBe("active");
    }
  });
});

describe("a refusal because of a Mission that continues, on the issuance-only assembly that advertises its layers and the Binding Profile (@spec mission-base#gating, #2095)", () => {
  /** The candidate assembly, restored once these witnesses have run on the issuance-only one. */
  let candidate: { as: BuiltAs; server: Server; issuer: string; records: string; signer: { key: CryptoKey; kid: string } } | undefined;

  beforeAll(async () => {
    candidate = { as, server, issuer, records, signer: signers.get(CLIENT) as { key: CryptoKey; kid: string } };
    server = createServer();
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    records = `${issuer}/missions`;
    as = await buildAuthorizationServer({
      issuer,
      capabilities: new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]),
      approvalSessions: SESSIONS,
      missionRecords: {
        clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"] }],
        operators: [{ ...OPERATOR, owners: [CLIENT, UNLISTED] }],
      },
    });
    server.on("request", as.provider.callback());
    signers.set(CLIENT, { key: (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey, kid: "ap-agent-auth" });
  });

  afterAll(() => {
    server.closeAllConnections();
    server.close();
    const restored = candidate as NonNullable<typeof candidate>;
    ({ as, server, issuer, records } = restored);
    signers.set(CLIENT, restored.signer);
  });

  it("refuses a refresh at the Mission's exhausted derivation limit with mission_refused, mission_refusal derivations_exhausted and no mission_error, and keeps the refresh token: presented again it is refused the same way, counting nothing (@spec mission-base#gating, #2095)", async () => {
    const meta = (await (await fetch(`${issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
    // @spec mission-base#metadata, binding-profile#conformance (#2095,
    // D1415): the verified configuration, which requires a Mission Intent,
    // so it advertises the profile and not mission_supported.
    expect(meta.mission_binding_profile_supported).toBe(true);
    expect(meta).not.toHaveProperty("mission_supported");
    const mission = await issued(missionRequest({ derivationLimit: 1 }));
    expect(as.kernel.get(mission.missionId)?.derivation_count).toBe(1);
    for (let attempt = 0; attempt < 2; attempt++) {
      const refused = await token(CLIENT, mission.keys, refreshParams(mission.refreshToken));
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error).toBe("mission_refused");
      expect(refused.body.mission_refusal).toBe("derivations_exhausted");
      expect(refused.body).not.toHaveProperty("mission_error");
      expect(refused.body).not.toHaveProperty("access_token");
      expect(refused.body).not.toHaveProperty("refresh_token");
      expect(as.kernel.get(mission.missionId)?.state).toBe("active");
      expect(as.kernel.get(mission.missionId)?.derivation_count).toBe(1);
    }
  });
});

describe("witnesses that move the controlled clock forward (@spec mission-base#gating, mission-base#approval, mission-base#governed, #2095)", () => {
  it("a code redeemed after its Mission's expires_at, under a 30-second Mission, gets no access token (@spec mission-base#gating, #2095)", async () => {
    const mission = await approved(CLIENT, missionRequest({ lifetime: 30 }));
    const expiresAt = Date.parse(as.kernel.get(mission.missionId)?.expires_at as string);
    controlledClock.advance(expiresAt - Date.now() + 1_000);
    expect(Date.now()).toBeGreaterThan(expiresAt);
    const refused = await token(CLIENT, await newKeys(), codeParams(mission.code, PAYMENTS));
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expectNoToken(refused);
  });

  it("records an expires_at no later than the one the approval page rendered when the decision comes 30 seconds after the rendering, though a lifetime counted from the decision would end later (@spec mission-base#approval, #2095)", async () => {
    const LIFETIME_S = 600;
    const pushed = await push(CLIENT, missionRequest({ lifetime: LIFETIME_S }));
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    const at = await interact(CLIENT, String(pushed.body.request_uri));
    const page = await render(at);
    const rendered = /<time class="mission-expires-at" datetime="([^"]*)">/.exec(page.html)?.[1] as string;
    expect(Date.parse(rendered)).toBeGreaterThan(Date.now());
    controlledClock.advance(30_000);
    const decided = await decide(at, page.revision);
    expect(decided.status, decided.body).toBe(303);
    const record = as.kernel.findByApprovalEvent(`apev_${at.uid}`);
    // A lifetime counted from the decision would end 30 seconds later than the page showed.
    expect(Date.parse(record?.created_at as string) + LIFETIME_S * 1000).toBeGreaterThan(Date.parse(rendered));
    expect(Date.parse(record?.expires_at as string)).toBe(Date.parse(rendered));
  });

  it("refuses the decision, creating no Mission, when the expires_at the approval page rendered has passed and the decision would record a later one (@spec mission-base#approval, #2095)", async () => {
    const LIFETIME_S = 60;
    const pushed = await push(CLIENT, missionRequest({ lifetime: LIFETIME_S }));
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    const at = await interact(CLIENT, String(pushed.body.request_uri));
    const page = await render(at);
    const rendered = Date.parse(/<time class="mission-expires-at" datetime="([^"]*)">/.exec(page.html)?.[1] as string);
    const before = missionCount();
    controlledClock.advance(rendered - Date.now() + 1_000);
    const decided = await decide(at, page.revision);
    expect(decided.status, decided.body).toBe(409);
    expect(JSON.parse(decided.body)).toMatchObject({ error: "approval_context_changed", changed: ["expires_at"] });
    expect(as.kernel.findByApprovalEvent(`apev_${at.uid}`)).toBeUndefined();
    expect(missionCount()).toBe(before);
  });

  it("at refresh outside a Mission, refuses invalid_target a named and a defaulted Mission-governed audience before the refresh token is consumed or rotated, and the refresh token still redeems, rotating, for an ungoverned audience (@spec mission-base#governed, #2095)", async () => {
    const keys = await newKeys();
    const first = await token(CLIENT, keys, codeParams(await ordinaryCode([REPORTS, PAYMENTS]), REPORTS));
    expectOrdinary(first, REPORTS);
    const refreshToken = String(first.body.refresh_token);
    const stored = (await as.provider.RefreshToken.find(refreshToken)) as unknown as { resource?: unknown; iat: number; exp: number };
    expect(stored.resource).toEqual([REPORTS, PAYMENTS]);
    // Past 70 percent of its lifetime this confidential client's refresh token
    // rotates on refresh, so a refusal after consumption would spend it.
    controlledClock.advance(Math.ceil((stored.exp - stored.iat) * 0.75) * 1000);
    expectGovernedRefusal(await token(CLIENT, keys, refreshParams(refreshToken, PAYMENTS)));
    // No resource named: the refresh token's own resources are the audiences.
    expectGovernedRefusal(await token(CLIENT, keys, refreshParams(refreshToken)));
    expect(((await as.provider.RefreshToken.find(refreshToken)) as unknown as { consumed?: unknown }).consumed).toBeFalsy();
    const rotated = await token(CLIENT, keys, refreshParams(refreshToken, REPORTS));
    expectOrdinary(rotated, REPORTS);
    expect(typeof rotated.body.refresh_token).toBe("string");
    expect(rotated.body.refresh_token).not.toBe(refreshToken);
  });
});
