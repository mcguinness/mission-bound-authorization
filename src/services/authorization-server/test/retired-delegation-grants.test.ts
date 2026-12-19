/**
 * @spec mission-base#gating, mission-base#lifecycle, mission#introspection
 * (#2095, owner ruling D1378 (1), design-removal 3.1): grants the retired
 * async delegation family and its delegation handle bound to a Mission. No
 * path writes either kind any more; both stay readable kinds of the bound-grant
 * index, so each test binds one directly. A refresh token under such a grant
 * belongs to no Mission's grant lineage: it is refused `invalid_grant` with
 * neither Mission member before any rotation, any check of the request's
 * authority and any gate (N2). An access token under one is not live:
 * introspection answers inactive, and the narrowing exchange and a
 * designation refuse it as a subject, saving nothing (N3). Discovery
 * advertises no async delegation profile (N13).
 *
 * The file runs on a controlled clock (D1091) and never moves it.
 */
import type { Server } from "node:http";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ALL_PROVIDER_CAPABILITIES } from "../src/adapters/capabilities.js";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DESIGNATION_TOKEN_TYPE } from "../src/adapters/delegation-exchange.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import type { MissionBoundGrantKind } from "../src/kernel/mission-bound-grant-store.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15549;
const ISSUER = `http://localhost:${PORT}`;
const TOKEN_ENDPOINT = `${ISSUER}/token`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
/** The client config/delegation.json lists as designable. */
const DESIGNEE = "subagent-invoice-extractor";
const VERIFIER = "retired-delegation-grants-verifier-0123456789-0123456789";
const SESSIONS = new ApprovalSessionStore();
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const AGENT = "ap-agent";
const MISSION_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const RETIRED: MissionBoundGrantKind[] = ["delegation-family", "delegation-handle"];

type DpopKeys = { privateKey: CryptoKey; jwk: JWK };
type Reply = { status: number; body: Record<string, unknown> };

let as: BuiltAs;
let server: Server;
const clientKeys = new Map<string, CryptoKey>();

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    actorProfiles: aiAgents("subagent-other"),
    // The full provider, plus the opt-in designation (N3).
    capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKeys.set(AGENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
});

async function newKeys(): Promise<DpopKeys> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
}

const nowS = (): number => Math.floor(Date.now() / 1000);

const clientAuth = async (clientId: string): Promise<Record<string, string>> => ({
  client_assertion: await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${clientId}-auth` })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKeys.get(clientId) as CryptoKey),
  client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
});

/** A token request as `clientId`, DPoP-bound under `keys` (one nonce retry). */
async function tokenAs(clientId: string, keys: DpopKeys, params: Record<string, string>): Promise<Reply> {
  const proof = (nonce?: string) =>
    new SignJWT({ htu: TOKEN_ENDPOINT, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(keys.privateKey);
  const send = async (nonce?: string) =>
    fetch(TOKEN_ENDPOINT, {
      method: "POST",
      headers: { ...FORM, dpop: await proof(nonce) },
      body: new URLSearchParams({ ...params, ...(await clientAuth(clientId)) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

type Jar = Map<string, string>;
const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
const keep = (jar: Jar, res: Response) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
};

const CHALLENGE = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");

const authority = (actions: string[]) => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

interface Issued {
  missionId: string;
  accessToken: string;
  refreshToken: string;
  keys: DpopKeys;
}

/**
 * A Mission approved for Alice over the browser, expiring at `expiresAt`, its
 * code redeemed by `ap-agent`. `betweenDecisionAndCommit` runs after the
 * decision and before the authorization code's save, which commits it.
 */
async function issueMission(goal: string, expiresAt: string, betweenDecisionAndCommit?: () => void): Promise<Issued> {
  const keys = await newKeys();
  const pushed = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      client_id: AGENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent: { goal, target_resources: [RESOURCE], expires_at: expiresAt } }),
      authorization_details: JSON.stringify(authority(["payments:invoice.read", "payments:remittance.send"])),
      ...(await clientAuth(AGENT)),
    }).toString(),
  });
  expect(pushed.status).toBe(201);
  const { request_uri } = (await pushed.json()) as { request_uri: string };
  const jar: Jar = new Map();
  const opened = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: AGENT, request_uri })}`, { redirect: "manual" });
  keep(jar, opened);
  const uid = (opened.headers.get("location") ?? "").split("/interaction/")[1] as string;
  // Bob logged in with mfa just now, approving for Alice.
  const headers = {
    ...browserApprovalHeaders(SESSIONS, uid, { sub: "bob", acr: "mfa", auth_time: nowS(), subject: "alice" }, cookieOf(jar)),
    "content-type": "application/json",
  };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  let res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(jar, res);
  betweenDecisionAndCommit?.();
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const redeemed = await tokenAs(AGENT, keys, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: VERIFIER,
    resource: RESOURCE,
  });
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  return {
    missionId: redeemed.body.mission_id as string,
    accessToken: redeemed.body.access_token as string,
    refreshToken: redeemed.body.refresh_token as string,
    keys,
  };
}


/** The derivations counted against `missionId`. */
const countOf = (missionId: string): number | undefined => as.kernel.get(missionId)?.derivation_count;

/** The refresh tokens and access tokens the provider saves while `fn` runs. */
async function savedDuring<T>(fn: () => Promise<T>): Promise<{ result: T; refreshTokens: number; accessTokens: number }> {
  let refreshTokens = 0;
  let accessTokens = 0;
  const onRefresh = (): void => {
    refreshTokens++;
  };
  const onAccess = (): void => {
    accessTokens++;
  };
  as.provider.on("refresh_token.saved", onRefresh);
  as.provider.on("access_token.saved", onAccess);
  try {
    return { result: await fn(), refreshTokens, accessTokens };
  } finally {
    as.provider.removeListener("refresh_token.saved", onRefresh);
    as.provider.removeListener("access_token.saved", onAccess);
  }
}

/**
 * A provider grant of `missionId`'s authority for `ap-agent`, bound in the
 * Mission-bound grant index as `kind`, with a refresh token under it bound to
 * `keys`: a lineage of that kind.
 */
async function seedLineage(missionId: string, kind: MissionBoundGrantKind, keys: DpopKeys): Promise<{ grantId: string; refreshToken: string }> {
  const record = as.kernel.get(missionId) as NonNullable<ReturnType<typeof as.kernel.get>>;
  const grant = new as.provider.Grant({ accountId: record.subject.sub, clientId: AGENT });
  for (const entry of record.authority_set) (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
  const grantId = await grant.save();
  as.kernel.missionBoundGrants.record({ grantId, missionId, kind });
  return { grantId, refreshToken: await saveRefreshToken(missionId, grantId, keys) };
}

/** Save a refresh token of `missionId`'s authority under `grantId`, bound to `keys`. */
async function saveRefreshToken(missionId: string, grantId: string, keys: DpopKeys): Promise<string> {
  const record = as.kernel.get(missionId) as NonNullable<ReturnType<typeof as.kernel.get>>;
  const rt = new as.provider.RefreshToken({
    accountId: record.subject.sub,
    client: await as.provider.Client.find(AGENT),
    grantId,
    gty: TOKEN_EXCHANGE_GRANT_TYPE,
    rar: record.authority_set,
    resource: RESOURCE,
  } as never);
  (rt as unknown as { jkt: string }).jkt = await calculateJwkThumbprint(keys.jwk);
  return rt.save();
}

/** Rewrite the index row of `grantId` to `kind`: no path writes a retired kind. */
const rebind = (grantId: string, kind: MissionBoundGrantKind): void => {
  as.kernel.missionBoundGrants.db.prepare("UPDATE mission_bound_grants SET kind = ? WHERE grant_id = ?").run(kind, grantId);
  expect(as.kernel.missionBoundGrants.resolve(grantId)?.kind).toBe(kind);
};

/** RFC 7662 introspection as the payments resource's registered principal. */
async function introspect(token: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${ISSUER}/introspect`, {
    method: "POST",
    headers: {
      ...FORM,
      authorization: `Basic ${Buffer.from("rs-payments:dev-introspection-rs-payments").toString("base64")}`,
    },
    body: new URLSearchParams({ token }).toString(),
  });
  return (await res.json()) as Record<string, unknown>;
}

/** The refusal shape of a refresh token that belongs to no Mission grant lineage. */
function expectLineageRefusal(reply: Reply, label: string): void {
  expect(reply.status, `${label}: ${JSON.stringify(reply.body)}`).toBe(400);
  expect(reply.body.error, label).toBe("invalid_grant");
  expect(reply.body, label).not.toHaveProperty("mission_error");
  expect(reply.body, label).not.toHaveProperty("mission_refusal");
  expect(reply.body, label).not.toHaveProperty("access_token");
  expect(reply.body, label).not.toHaveProperty("refresh_token");
}

describe("a refresh token under a grant the retired async delegation family bound belongs to no Mission grant lineage (@spec mission-base#gating, mission-base#lifecycle, #2095, D1378)", () => {
  it("is refused invalid_grant with neither Mission member before any rotation, check of the request's authority or gate, whatever the Mission's state (active, suspended, revoked, purged), saving and counting nothing, while the same seeding under a live kind refreshes (N2)", async () => {
    const { missionId, keys } = await issueMission("Pay Acme invoices (a retired family)", MISSION_EXP);
    // Nothing saves under a retired kind, so the lineage is seeded under a
    // live one and its index row rewritten to the retired kind.
    const family = await seedLineage(missionId, "dispatch-handoff", keys);
    rebind(family.grantId, "delegation-family");
    const live = await seedLineage(missionId, "dispatch-handoff", keys);
    const refresh = (refreshToken: string, extra: Record<string, string> = {}) =>
      savedDuring(() => tokenAs(AGENT, keys, { grant_type: "refresh_token", refresh_token: refreshToken, ...extra }));

    // The seeding is sound: the same lineage under a live kind refreshes.
    const control = await refresh(live.refreshToken);
    expect(control.result.status, JSON.stringify(control.result.body)).toBe(200);
    expect((decodeJwt(control.result.body.access_token as string).mission as { id?: string }).id).toBe(missionId);

    const before = countOf(missionId);
    const active = await refresh(family.refreshToken);
    expectLineageRefusal(active.result, "active");
    expect([active.refreshTokens, active.accessTokens]).toEqual([0, 0]);
    // Refused before the request's own authorization_details are checked.
    const unsupported = await refresh(family.refreshToken, {
      authorization_details: JSON.stringify([{ type: "not_a_registered_type" }]),
    });
    expectLineageRefusal(unsupported.result, "unsupported authorization_details");
    expect(countOf(missionId)).toBe(before);
    // Nor does a refresh token save under the grant, where the seeding under
    // a live kind saved one: its lifetime refuses it.
    await expect(saveRefreshToken(missionId, family.grantId, keys)).rejects.toMatchObject({ error: "invalid_grant" });

    // Refused before the gate: not mission_refused under a suspension.
    as.kernel.transition(missionId, "suspend");
    const suspended = await refresh(family.refreshToken);
    expectLineageRefusal(suspended.result, "suspended");
    expect([suspended.refreshTokens, suspended.accessTokens]).toEqual([0, 0]);
    as.kernel.transition(missionId, "resume");
    expect(countOf(missionId)).toBe(before);

    // Refused before the gate: no mission_error once the Mission ends.
    as.kernel.transition(missionId, "revoke");
    const revoked = await refresh(family.refreshToken);
    expectLineageRefusal(revoked.result, "revoked");
    expect([revoked.refreshTokens, revoked.accessTokens]).toEqual([0, 0]);

    // And once the Mission record no longer resolves (absorbs #40).
    as.kernel.db.prepare("DELETE FROM missions WHERE id = ?").run(missionId);
    expect(as.kernel.get(missionId)).toBeUndefined();
    const purged = await refresh(family.refreshToken);
    expectLineageRefusal(purged.result, "purged");
    expect([purged.refreshTokens, purged.accessTokens]).toEqual([0, 0]);
  });
});

describe("an access token under a grant the retired async delegation family or its delegation handle bound is not live (@spec mission#introspection, mission-base#exchange, mission#designation, mission-base#gating, #2095, D1378)", () => {
  it.each(RETIRED)(
    "%s: introspection answers inactive where it answered active, and the narrowing exchange and a designation, which served it under a live kind, refuse it as a subject invalid_request with neither Mission member, saving and counting nothing (N3)",
    async (kind) => {
      const { missionId, keys } = await issueMission(`Pay Acme invoices (a retired ${kind})`, MISSION_EXP);
      const lineage = await seedLineage(missionId, "dispatch-handoff", keys);
      const minted = await tokenAs(AGENT, keys, { grant_type: "refresh_token", refresh_token: lineage.refreshToken });
      expect(minted.status, JSON.stringify(minted.body)).toBe(200);
      const accessToken = minted.body.access_token as string;
      const narrow = () =>
        tokenAs(AGENT, keys, {
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: accessToken,
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          resource: RESOURCE,
        });
      const designate = () =>
        tokenAs(AGENT, keys, {
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: accessToken,
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          requested_token_type: DESIGNATION_TOKEN_TYPE,
          audience: DESIGNEE,
        });

      // Under a live kind the token is live: introspection answers active,
      // and the narrowing exchange and a designation serve it.
      expect(await introspect(accessToken)).toMatchObject({ active: true });
      const narrowed = await narrow();
      expect(narrowed.status, String(narrowed.body.error_description)).toBe(200);
      const designated = await designate();
      expect(designated.status, String(designated.body.error_description)).toBe(200);
      expect(decodeJwt(designated.body.access_token as string).may_act).toMatchObject({ sub: DESIGNEE });

      rebind(lineage.grantId, kind);
      expect(await introspect(accessToken)).toEqual({ active: false });
      const before = countOf(missionId);
      for (const [label, request] of [["narrowing", narrow], ["designation", designate]] as const) {
        const refused = await savedDuring(request);
        expect(refused.result.status, `${label}: ${JSON.stringify(refused.result.body)}`).toBe(400);
        expect(refused.result.body.error, label).toBe("invalid_request");
        expect(refused.result.body, label).not.toHaveProperty("mission_error");
        expect(refused.result.body, label).not.toHaveProperty("mission_refusal");
        expect(refused.result.body, label).not.toHaveProperty("access_token");
        expect([refused.refreshTokens, refused.accessTokens], label).toEqual([0, 0]);
      }
      expect(countOf(missionId)).toBe(before);
    },
  );
});

describe("discovery advertises no async delegation profile (@spec mission#discovery, #2095, D1378)", () => {
  it("the metadata carries no delegated_refresh_token_profile_supported, while identity_continuation_supported stays (N13)", async () => {
    const meta = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    expect(meta).not.toHaveProperty("delegated_refresh_token_profile_supported");
    expect(meta.identity_continuation_supported).toBe(true);
  });
});
