/**
 * @spec device-authorization#issuance, mission-base#gating (#2095): a device
 * access token request refused while its Mission continues leaves the
 * `device_code` unconsumed with its original expiry: oidc-provider asks to
 * consume the code before the save-time gate runs, and the AS commits that
 * consumption only once the response does not leave the code usable. A
 * suspension after the gate leaves its decision standing. A Mission that has
 * ended is refused `invalid_grant` with `mission_error`; a successful first
 * delivery carries the Intent and Subject confirmations, and a refresh
 * carries neither.
 *
 * The file runs on a controlled clock (D1091). `agent-A1` is the public
 * device client the shipped `acme-people` authority source names; Alice is
 * the Subject, and Bob approves for her.
 */
import { type Server } from "node:http";
import { intentHash, type JsonValue } from "@mission/core";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { exportJWK, generateKeyPair, type CryptoKey, type JWK, SignJWT } from "jose";
import MemoryAdapter from "oidc-provider/lib/adapters/memory_adapter.js";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  GateError,
  MissionStateUnavailableError,
  type ProviderCapability,
} from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { commitAtNextIssue } from "./release-fence.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15531;
const ISSUER = `http://localhost:${PORT}`;
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource as string;
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];
const INTENT = { goal: "Reconcile Q3 invoices.", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT };
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const PUBLIC = "agent-A1";
const SESSIONS = new ApprovalSessionStore();
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const ALICE_BY_BOB = { sub: "bob", subject: "alice" };
const CONFIRMED = { decision: "approve", confirm_user_code: true, confirm_started: true };

let as: BuiltAs;
let server: Server;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    approvalSessions: SESSIONS,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    capabilities: new Set<ProviderCapability>([...ALL_PROVIDER_CAPABILITIES, "device-authorization"]),
    testClients: [
      {
        client_id: PUBLIC,
        token_endpoint_auth_method: "none",
        grant_types: [DEVICE_GRANT, "refresh_token"],
        response_types: [],
        redirect_uris: [],
        authorization_details_types: ["mission_resource_access"],
      },
    ],
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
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
const hidden = (html: string, name: string): string => {
  const m = new RegExp(`name="${name}" value="([^"]*)"`).exec(html);
  if (!m) throw new Error(`no ${name} input in ${html.slice(0, 400)}`);
  return m[1] as string;
};

type Keys = { privateKey: CryptoKey; jwk: JWK };
const newKeys = async (): Promise<Keys> => {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
};

/** The token endpoint as the public client, with a DPoP proof under `k`. */
async function token(params: Record<string, string>, k: Keys): Promise<{ status: number; body: Record<string, unknown> }> {
  const htu = `${ISSUER}/token`;
  const dpop = await new SignJWT({ htu, htm: "POST" })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: k.jwk })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(k.privateKey);
  const res = await fetch(htu, {
    method: "POST",
    headers: { ...FORM, dpop },
    body: new URLSearchParams({ ...params, client_id: PUBLIC }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

const poll = (deviceCode: string, k: Keys) => token({ grant_type: DEVICE_GRANT, device_code: deviceCode }, k);

interface Session {
  deviceCode: string;
  uid: string;
}

/** A pending device session: its `device_code` and `user_code`. */
interface Started {
  deviceCode: string;
  userCode: string;
}

/** A started session whose `user_code` the user entered and confirmed: its approval interaction, still undecided. */
interface Entered extends Started {
  uid: string;
  jar: Jar;
}

/**
 * A device session the Approver approved: the device authorization request,
 * the `user_code` entered and confirmed in a second user agent, and Bob's
 * approval for Alice on the rendered approval page.
 */
async function approvedSession(): Promise<Session> {
  const entered = await enterUserCode(await startSession());
  await approve(entered);
  return { deviceCode: entered.deviceCode, uid: entered.uid };
}

/** The device authorization request. */
async function startSession(): Promise<Started> {
  const da = await fetch(`${ISSUER}/device/auth`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      client_id: PUBLIC,
      resource: RESOURCE,
      mission_intent: JSON.stringify({ intent: INTENT }),
      authorization_details: JSON.stringify(READ),
    }).toString(),
  });
  const authorized = (await da.json()) as Record<string, string>;
  expect(da.status, JSON.stringify(authorized)).toBe(200);
  return { deviceCode: authorized.device_code as string, userCode: authorized.user_code as string };
}

/** The `user_code` entered and confirmed in a second user agent, reaching the undecided approval interaction. */
async function enterUserCode(started: Started): Promise<Entered> {
  const { userCode } = started;
  const jar: Jar = new Map();
  let res = await fetch(`${ISSUER}/device`, { redirect: "manual" });
  keep(jar, res);
  let html = await res.text();
  const form = (xsrf: string, more: Record<string, string> = {}) =>
    new URLSearchParams({ xsrf, user_code: userCode, ...more }).toString();
  res = await fetch(`${ISSUER}/device`, {
    method: "POST",
    redirect: "manual",
    headers: { ...FORM, cookie: cookieOf(jar) },
    body: form(hidden(html, "xsrf")),
  });
  keep(jar, res);
  html = await res.text();
  res = await fetch(`${ISSUER}/device`, {
    method: "POST",
    redirect: "manual",
    headers: { ...FORM, cookie: cookieOf(jar) },
    body: form(hidden(html, "xsrf"), { confirm: "yes" }),
  });
  keep(jar, res);
  const location = res.headers.get("location") ?? "";
  expect(location).toMatch(/\/interaction\/[^/]+$/);
  return { ...started, uid: location.split("/interaction/")[1] as string, jar };
}

/** Bob's approval for Alice on the rendered approval page. */
async function approve(entered: Entered): Promise<void> {
  const { uid, jar } = entered;
  const headers = browserApprovalHeaders(SESSIONS, uid, ALICE_BY_BOB, cookieOf(jar));
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  const decided = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ ...CONFIRMED, render_revision }),
  });
  expect(decided.status, await decided.text()).toBe(200);
}

const missionOf = (s: Session): string => {
  const id = as.kernel.findByApprovalEvent(`apev_${s.uid}`)?.id;
  if (!id) throw new Error("the approval created no Mission");
  return id;
};

/** The stored device code: whether it is consumed, and its expiry. */
async function storedCode(deviceCode: string): Promise<{ consumed: unknown; exp: unknown }> {
  const code = await as.provider.DeviceCode.find(deviceCode, { ignoreExpiration: true });
  if (!code) throw new Error("no device code");
  return { consumed: code.consumed, exp: code.exp };
}

const derivations = (id: string) => as.kernel.get(id)?.derivation_count;

describe("a device code survives a non-ending refusal (@spec device-authorization#issuance, mission-base#gating, #2095)", () => {
  it("a poll refused mission_refused at the save-time gate while the Mission is suspended spends nothing; after resume one poll redeems the code and a later one is refused invalid_grant", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    const before = await storedCode(s.deviceCode);
    as.kernel.transition(id, "suspend");
    const gate = vi.spyOn(as.kernel, "gateDerivation");
    const keys = await newKeys();

    const refused = await poll(s.deviceCode, keys);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("mission_refused");
    expect(refused.body.mission_refusal).toBe("suspended");
    expect(refused.body.mission_error).toBeUndefined();
    expect(refused.body.access_token).toBeUndefined();
    // The gate refused after oidc-provider asked to consume the code; the
    // code is unconsumed, with its original expiry, and nothing was counted.
    expect(gate).toHaveBeenCalledTimes(1);
    expect(derivations(id)).toBe(0);
    expect(await storedCode(s.deviceCode)).toEqual({ consumed: undefined, exp: before.exp });

    as.kernel.transition(id, "resume");
    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.mission_id).toBe(id);
    expect(typeof redeemed.body.access_token).toBe("string");
    expect(derivations(id)).toBe(1);

    const later = await poll(s.deviceCode, keys);
    expect(later.status).toBe(400);
    expect(later.body.error).toBe("invalid_grant");
    expect(later.body.access_token).toBeUndefined();
    expect(derivations(id)).toBe(1);
  });

  it("a suspension that lands after the save-time gate releases the token, and that response spends the code", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    const keys = await newKeys();
    const committed = commitAtNextIssue(as, "suspend");
    let won: Awaited<ReturnType<typeof poll>>;
    try {
      won = await poll(s.deviceCode, keys);
    } finally {
      committed.disarm();
    }
    expect(committed.missionId()).toBe(id);
    expect(won.status, JSON.stringify(won.body)).toBe(200);
    expect(typeof won.body.access_token).toBe("string");
    expect(as.kernel.get(id)?.state).toBe("suspended");
    expect((await storedCode(s.deviceCode)).consumed).toEqual(expect.any(Number));

    as.kernel.transition(id, "resume");
    const later = await poll(s.deviceCode, keys);
    expect(later.status).toBe(400);
    expect(later.body.error).toBe("invalid_grant");
    expect(later.body.mission_refusal).toBeUndefined();
    expect(later.body.access_token).toBeUndefined();
    expect(derivations(id)).toBe(1);
  });

  it("a transient refusal at the gate leaves the code unconsumed, and the next poll redeems it", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    const before = await storedCode(s.deviceCode);
    vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce(() => {
      throw new MissionStateUnavailableError("the Mission's state could not be read");
    });
    const keys = await newKeys();

    const unavailable = await poll(s.deviceCode, keys);
    expect(unavailable.status, JSON.stringify(unavailable.body)).toBe(503);
    expect(unavailable.body.error).toBe("temporarily_unavailable");
    expect(unavailable.body.mission_error).toBeUndefined();
    expect(unavailable.body.mission_refusal).toBeUndefined();
    expect(await storedCode(s.deviceCode)).toEqual({ consumed: undefined, exp: before.exp });

    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.mission_id).toBe(id);
  });

  it("a Mission that ended after approval is refused invalid_grant with mission_error and no mission_refusal", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    as.kernel.transition(id, "revoke");
    const refused = await poll(s.deviceCode, await newKeys());
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(refused.body.mission_error).toBe("revoked");
    expect(refused.body.mission_refusal).toBeUndefined();
    expect(refused.body.access_token).toBeUndefined();
  });

  it("a Mission whose stored termination is unreadable is refused 503 temporarily_unavailable with neither Mission member; the device code stays unconsumed with its original expiry, and once the lifecycle reads again the next poll redeems it", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    const before = await storedCode(s.deviceCode);
    const counted = derivations(id);
    as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", id);
    const keys = await newKeys();
    const refused = await poll(s.deviceCode, keys);
    expect(refused.status, JSON.stringify(refused.body)).toBe(503);
    expect(refused.body.error).toBe("temporarily_unavailable");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("mission_refusal");
    expect(refused.body.access_token).toBeUndefined();
    expect(await storedCode(s.deviceCode)).toEqual({ consumed: undefined, exp: before.exp });
    expect(derivations(id)).toBe(counted);
    as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(id);
    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });

  it("an expired device code takes precedence over a continuing refusal: the poll receives expired_token", async () => {
    const s = await approvedSession();
    as.kernel.transition(missionOf(s), "suspend");
    const code = await as.provider.DeviceCode.find(s.deviceCode, { ignoreExpiration: true });
    if (!code) throw new Error("no device code");
    code.exp = Math.floor(Date.now() / 1000) - 1;
    await code.save();
    const refused = await poll(s.deviceCode, await newKeys());
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("expired_token");
    expect(refused.body.mission_refusal).toBeUndefined();
  });
});

describe("a refusal at the first device redemption because of the authority, or a dependency the gate cannot establish, keeps the device code (@spec device-authorization#issuance, mission-base#gating, #2095)", () => {
  it("a device code whose Mission's authority is fully contained is refused invalid_target with neither Mission member; the code stays unconsumed with its original expiry and the Mission unchanged", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    as.kernel.contain(id, {
      event: { type: "test.narrowing", source: "device-redemption.test", observed_at: new Date().toISOString(), event_id: crypto.randomUUID() },
      remove: [{ resource: RESOURCE }],
    });
    const record = as.kernel.get(id);
    const before = await storedCode(s.deviceCode);
    const refused = await poll(s.deviceCode, await newKeys());
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_target");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("mission_refusal");
    expect(refused.body.access_token).toBeUndefined();
    expect(await storedCode(s.deviceCode)).toEqual({ consumed: undefined, exp: before.exp });
    const after = as.kernel.get(id);
    expect({ state: after?.state, version: after?.version, count: after?.derivation_count }).toEqual({
      state: "active",
      version: record?.version,
      count: record?.derivation_count,
    });
  });

  it("an authority dependency the gate cannot establish is refused 503 temporarily_unavailable with neither Mission member, and the next poll redeems the same device code", async () => {
    const s = await approvedSession();
    const before = await storedCode(s.deviceCode);
    vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
      throw new GateError("authority_dependency", `mission ${id}: its declared authority dependency is not established`);
    });
    const keys = await newKeys();
    const unavailable = await poll(s.deviceCode, keys);
    expect(unavailable.status, JSON.stringify(unavailable.body)).toBe(503);
    expect(unavailable.body.error).toBe("temporarily_unavailable");
    expect(unavailable.body).not.toHaveProperty("mission_error");
    expect(unavailable.body).not.toHaveProperty("mission_refusal");
    expect(await storedCode(s.deviceCode)).toEqual({ consumed: undefined, exp: before.exp });
    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });
});

describe("the first device delivery confirms the Intent and the Subject (@spec device-authorization#issuance, mission-intent#confirming, mission-approval-ceremony#confirming, #2095)", () => {
  it("carries mission_intent_hash over the submitted Intent and mission_subject on the first delivery, and neither on a refresh", async () => {
    const s = await approvedSession();
    const keys = await newKeys();
    const first = await poll(s.deviceCode, keys);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(typeof first.body.refresh_token).toBe("string");
    // The client's own computation: the intent anchor over the Intent it submitted, with this issuer.
    expect(first.body.mission_intent_hash).toBe(intentHash(ISSUER, INTENT as unknown as JsonValue));
    expect(first.body.mission_subject).toEqual({ iss: ISSUER, sub: "alice" });

    const refreshed = await token({ grant_type: "refresh_token", refresh_token: first.body.refresh_token as string }, keys);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(refreshed.body).not.toHaveProperty("mission_intent_hash");
    expect(refreshed.body).not.toHaveProperty("mission_subject");
  });
});

describe("a device code presented again revokes the lineage, which ends the Mission (@spec device-authorization#issuance, mission-base#lifecycle, #2095)", () => {
  it("a device code presented again after its success is refused invalid_grant with neither mission_error nor mission_refusal, and the Mission ends revoked", async () => {
    const s = await approvedSession();
    const first = await poll(s.deviceCode, await newKeys());
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const missionId = missionOf(s);
    expect(as.kernel.get(missionId)?.state).toBe("active");
    const again = await poll(s.deviceCode, await newKeys());
    expect(again.status).toBe(400);
    expect(again.body.error).toBe("invalid_grant");
    expect(again.body.mission_error).toBeUndefined();
    expect(again.body.mission_refusal).toBeUndefined();
    expect(again.body.access_token).toBeUndefined();
    expect(as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
  });
});

/** Whether the Mission's grant lineage is intact: its approval grant still exists at the provider. */
async function lineageIntact(missionId: string): Promise<boolean> {
  const grantId = as.kernel.get(missionId)?.grant_id;
  return typeof grantId === "string" && (await as.provider.Grant.find(grantId)) !== undefined;
}

/** The Mission's lifecycle: its state, version and any termination reason. */
const lifecycleOf = (id: string) => {
  const r = as.kernel.get(id);
  return { state: r?.state, version: r?.version, terminated: r?.termination?.reason };
};

/** A pending poll's answer: `authorization_pending`, with no Mission member and no token. */
function expectPending(res: Awaited<ReturnType<typeof poll>>, label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(400);
  expect(res.body.error, label).toBe("authorization_pending");
  expect(res.body, label).not.toHaveProperty("mission_error");
  expect(res.body, label).not.toHaveProperty("mission_refusal");
  expect(res.body, label).not.toHaveProperty("access_token");
}

/** A deferred step: `wait` blocks until `release` runs, and `reached` resolves once a caller waits. */
function barrier(): { wait: () => Promise<void>; release: () => void; reached: Promise<void> } {
  let release!: () => void;
  let arrive!: () => void;
  const open = new Promise<void>((r) => {
    release = r;
  });
  const reached = new Promise<void>((r) => {
    arrive = r;
  });
  return {
    wait: async () => {
      arrive();
      await open;
    },
    release,
    reached,
  };
}

describe("a re-presentation the device flow permits is not replay: it revokes nothing and the Mission continues (@spec device-authorization#issuance, mission-base#gating, #2095, D1378)", () => {
  it("a poll while the session is pending, before the user code is entered and while its approval is undecided, receives authorization_pending and revokes nothing; once approved the code redeems and the Mission stays active", async () => {
    const started = await startSession();
    const keys = await newKeys();
    expectPending(await poll(started.deviceCode, keys), "before the user code is entered");
    const entered = await enterUserCode(started);
    expectPending(await poll(started.deviceCode, keys), "approval undecided");
    expect(as.kernel.findByApprovalEvent(`apev_${entered.uid}`)).toBeUndefined();

    await approve(entered);
    const id = missionOf(entered);
    const approved = lifecycleOf(id);
    expect(approved).toEqual({ state: "active", version: approved.version, terminated: undefined });
    expect(await lineageIntact(id)).toBe(true);
    const redeemed = await poll(started.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(lifecycleOf(id)).toEqual(approved);
    expect(await lineageIntact(id)).toBe(true);
  });

  it("a poll after the approval commits the Mission and before the device code records the approval receives authorization_pending and revokes nothing; the code then redeems", async () => {
    const entered = await enterUserCode(await startSession());
    const keys = await newKeys();
    const held = barrier();
    const save = as.provider.DeviceCode.prototype.save;
    vi.spyOn(as.provider.DeviceCode.prototype, "save").mockImplementation(async function (
      this: InstanceType<BuiltAs["provider"]["DeviceCode"]>,
      ...args: Parameters<typeof save>
    ) {
      // The approval's own write of the device code: the Mission is committed.
      if (this.accountId) await held.wait();
      return save.apply(this, args);
    });
    const deciding = approve(entered);
    await held.reached;
    let id: string;
    try {
      id = missionOf(entered);
      const committed = lifecycleOf(id);
      expect(committed.state).toBe("active");
      expectPending(await poll(entered.deviceCode, keys), "approved, not yet recorded on the code");
      expect(lifecycleOf(id)).toEqual(committed);
      expect(await lineageIntact(id)).toBe(true);
    } finally {
      held.release();
    }
    await deciding;
    const redeemed = await poll(entered.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(lifecycleOf(id).state).toBe("active");
  });

  it("a code kept by a continuing refusal, presented again while the Mission stays suspended, is refused mission_refused again and revokes nothing; after resume it redeems", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    as.kernel.transition(id, "suspend");
    const suspended = lifecycleOf(id);
    const keys = await newKeys();
    for (const label of ["first", "presented again"]) {
      const refused = await poll(s.deviceCode, keys);
      expect(refused.status, `${label}: ${JSON.stringify(refused.body)}`).toBe(400);
      expect(refused.body.error, label).toBe("mission_refused");
      expect(refused.body.mission_refusal, label).toBe("suspended");
      expect(refused.body, label).not.toHaveProperty("mission_error");
    }
    expect(lifecycleOf(id)).toEqual(suspended);
    expect(await lineageIntact(id)).toBe(true);
    as.kernel.transition(id, "resume");
    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(lifecycleOf(id)).toMatchObject({ state: "active", terminated: undefined });
    expect(await lineageIntact(id)).toBe(true);
  });

  it("a code kept by a transient refusal is presented again and redeems; nothing is revoked and the Mission stays active", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    const before = lifecycleOf(id);
    vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce(() => {
      throw new MissionStateUnavailableError("the Mission's state could not be read");
    });
    const keys = await newKeys();
    const unavailable = await poll(s.deviceCode, keys);
    expect(unavailable.status, JSON.stringify(unavailable.body)).toBe(503);
    expect(lifecycleOf(id)).toEqual(before);
    expect(await lineageIntact(id)).toBe(true);
    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(lifecycleOf(id)).toEqual(before);
    expect(await lineageIntact(id)).toBe(true);
  });

  it("a poll while another redemption of the code is in flight is refused invalid_grant with neither Mission member and revokes nothing; the in-flight redemption delivers", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    const before = lifecycleOf(id);
    const held = barrier();
    const drain = as.kernel.drainLifecycleOutbox.bind(as.kernel);
    // The in-flight redemption pauses after its handler answered, with the code held.
    vi.spyOn(as.kernel, "drainLifecycleOutbox").mockImplementationOnce(async () => {
      await held.wait();
      return drain();
    });
    const inFlight = poll(s.deviceCode, await newKeys());
    await held.reached;
    let concurrent: Awaited<ReturnType<typeof poll>>;
    try {
      concurrent = await poll(s.deviceCode, await newKeys());
    } finally {
      held.release();
    }
    const won = await inFlight;
    expect(won.status, JSON.stringify(won.body)).toBe(200);
    expect(concurrent.status, JSON.stringify(concurrent.body)).toBe(400);
    expect(concurrent.body.error).toBe("invalid_grant");
    expect(concurrent.body).not.toHaveProperty("mission_error");
    expect(concurrent.body).not.toHaveProperty("mission_refusal");
    expect(concurrent.body).not.toHaveProperty("access_token");
    expect(lifecycleOf(id)).toEqual(before);
    expect(await lineageIntact(id)).toBe(true);
  });

  it("a poll that reads the code after the in-flight redemption consumed it and before that redemption's response is decided is concurrent: refused invalid_grant, revoking nothing, and the in-flight redemption delivers", async () => {
    const s = await approvedSession();
    const id = missionOf(s);
    const before = lifecycleOf(id);
    const held = barrier();
    const consume = MemoryAdapter.prototype.consume;
    // The store's consumption of this code completes, then its acknowledgment pauses.
    vi.spyOn(MemoryAdapter.prototype, "consume").mockImplementation(async function (this: MemoryAdapter, cid: string) {
      await consume.call(this, cid);
      if (cid === s.deviceCode) await held.wait();
    });
    const inFlight = poll(s.deviceCode, await newKeys());
    await held.reached;
    expect((await storedCode(s.deviceCode)).consumed).toBeUndefined();
    let concurrent: Awaited<ReturnType<typeof poll>>;
    try {
      concurrent = await poll(s.deviceCode, await newKeys());
    } finally {
      held.release();
    }
    const won = await inFlight;
    expect(won.status, JSON.stringify(won.body)).toBe(200);
    expect(concurrent.status, JSON.stringify(concurrent.body)).toBe(400);
    expect(concurrent.body.error).toBe("invalid_grant");
    expect(concurrent.body).not.toHaveProperty("mission_error");
    expect(concurrent.body).not.toHaveProperty("mission_refusal");
    expect(lifecycleOf(id)).toEqual(before);
    expect(await lineageIntact(id)).toBe(true);
    // Once the in-flight redemption is answered, a presentation is replay.
    expect((await storedCode(s.deviceCode)).consumed).toEqual(expect.any(Number));
  });
});
