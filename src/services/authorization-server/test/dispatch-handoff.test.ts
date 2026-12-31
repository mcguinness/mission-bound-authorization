/**
 * @spec draft-mcguinness-oauth-mission-template#dispatch-handoff (#1158; D357,
 * D358, D361)
 *
 * The Dispatch Handoff over real HTTP. The Dispatcher (ap-agent) holds a
 * dispatched instance's token, bound to its own key; the instance's selected
 * Agent (subagent-invoice-extractor, its recorded client_id) is the approved
 * agent. The Dispatcher exchanges the token (the mission-dispatch-handoff type)
 * for a single-use grant naming the Agent; the Agent redeems it under RFC 7523
 * with its own key for an access token whose audience the Mission Issuer
 * assigns from the handed-off authority (#2095, D1378), then narrows that
 * token. Covered:
 *   - D357's acceptance bar: possession of the instance token's key, the
 *     recipient from the record and authenticated with its own key, authority
 *     within the presented token's and the current effective set, the
 *     continuation that follows, and refusals of the wrong recipient, wrong
 *     key, wrong audience and broader authority;
 *   - D361, D1386: selection by the handoff token type, conflicting selectors refused
 *     without falling through, the grant's `aud` and `client_id`, single use,
 *     and the grant's own validation (typ, aud, exp);
 *   - the redeemed token's audience on an instance approved for two
 *     resources, and the 503 for a stored lifecycle the AS cannot read on
 *     both legs (#2095, D1378);
 *   - #1195 (D387, D390): a Dispatcher that is its instance's selected Agent
 *     skips the handoff and narrows the instance token itself, counted;
 *     refusals of the wrong client, wrong key and an inactive instance.
 */

import { createHash } from "node:crypto";
import { type Server } from "node:http";
import { intentHash, type JsonValue } from "@mission/core";
import {
  CANONICAL_RESOURCE,
  contractsRequiring,
  currentContractRef,
  DERIVATION_POLICY,
  demoReconciliationTemplate,
  DEV_SERVICE_TOKEN,
  pinnedToCurrentContract,
  TOPOLOGY,
} from "@mission/demo-data";
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  jwtVerify,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { SWITCHED_RETRY_AFTER_S, switchableDpopReplay } from "./dpop-replay-switch.helper.js";
import {
  delegationWithMatcher,
  MATCHER_LIST_CASES,
  MATCHER_REPRODUCTION,
  type MatcherList,
  WELL_FORMED_MATCHER,
} from "./malformed-matcher.helper.js";
import { commitAtNextIssue, commitDuringDrain, expectFenceRefusal } from "./release-fence.helper.js";
import { INVALID_SUBJECT_TOKENS, resignWithCnf } from "./subject-possession.helper.js";
import { CHILD_GRANT_TYP, CHILD_JWT_BEARER_GRANT_TYPE } from "../src/adapters/child-grant.js";
import {
  ACCESS_TOKEN_TOKEN_TYPE,
  JWT_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from "../src/adapters/continuation-grant.js";
import { DESIGNATION_TOKEN_TYPE } from "../src/adapters/delegation-exchange.js";
import {
  DISPATCH_HANDOFF_CONFLICTS,
  DISPATCH_HANDOFF_TOKEN_TYPE,
  DISPATCH_HANDOFF_TYP,
  MAX_DISPATCH_HANDOFF_LIFETIME_S,
  verifyDispatchHandoffGrant,
} from "../src/adapters/dispatch-handoff.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { DISPATCH_HANDOFF_SKEW_MS, DispatchHandoffStore } from "../src/kernel/dispatch-handoff-store.js";
import { GateError } from "../src/kernel/kernel.js";
import type { AuthorityEntry, MissionRecord } from "../src/kernel/types.js";
import {
  ALL_PROVIDER_CAPABILITIES,
  buildAuthorizationServer,
  type BuiltAs,
  type ProviderCapability,
  SourceUnavailableError,
} from "../src/index.js";
import { FAR_EXPIRES_AT } from "./relative-expiry.helper.js";
import { nestedPastStrictReader, withRawBrackets } from "./nested-json.helper.js";
import { roundedIntegersByEntry } from "../src/kernel/intent.js";

const PORT = 14583;
const ISSUER = `http://localhost:${PORT}`;
const TOKEN_ENDPOINT = `${ISSUER}/token`;
const RESOURCE = CANONICAL_RESOURCE;
/** A second resource the demo reconciliation template may read (reports). */
const REPORTS = "http://localhost:4410/api";
const FAR_FUTURE = FAR_EXPIRES_AT;
/** The fixed instant the newer tests run at (D1091). */
const FIXED_NOW_MS = Date.parse("2026-11-02T12:00:00.000Z");
const AGENT_ID = "subagent-invoice-extractor";
/** A test-only client registered for both grants, never the instance's Agent. */
const INTRUDER_ID = "test-handoff-intruder";

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Party = "dispatcher" | "agent" | "intruder";

let as: BuiltAs;
let asServer: Server;
let tokenKey: CryptoKey; // the test-held AS token key (testTokenSigningJwk)
const clientKeys: Partial<Record<Party, CryptoKey>> = {};
const clientKids: Record<Party, string> = {
  dispatcher: "ap-agent-auth",
  agent: `${AGENT_ID}-auth`,
  intruder: `${INTRUDER_ID}-auth`,
};
const clientIds: Record<Party, string> = { dispatcher: "ap-agent", agent: AGENT_ID, intruder: INTRUDER_ID };
let dispatcherDpop: Keys;
let agentDpop: Keys;
let otherDpop: Keys;
let dispatcherJkt: string;
let agentJkt: string;
let seq = 0;
/** The injected authority source's outage switch: set, every resolution raises the transient class. */
let sourceOutage: string | undefined;

async function clientAssertion(party: Party): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: clientKids[party] })
    .setIssuer(clientIds[party])
    .setSubject(clientIds[party])
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKeys[party] as CryptoKey);
}

async function dpopProof(keys: Keys, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu: TOKEN_ENDPOINT, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

/**
 * A DPoP proof carrying exactly `claims` over the defaults (no automatic
 * `iat`), under `keys`; `jwk` replaces the header key.
 */
async function rawProof(keys: Keys, claims: Record<string, unknown>, jwk?: JWK): Promise<string> {
  return new SignJWT({ htu: TOKEN_ENDPOINT, htm: "POST", jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: jwk ?? (await exportJWK(keys.publicKey)) })
    .sign(keys.privateKey);
}

const nowS = (): number => Math.floor(Date.now() / 1000);

/** POST /token as `party` with a DPoP proof under `keys`, with the dpop-nonce retry. */
async function tokenRequest(
  party: Party,
  keys: Keys,
  params: Record<string, string>,
  proof: (extra: Record<string, unknown>) => Promise<string> = (extra) => dpopProof(keys, extra),
): Promise<Response> {
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(TOKEN_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(party),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

interface Instance {
  missionId: string;
  token: string;
  authority: AuthorityEntry[];
  /** The Dispatch response's refresh token: present only when the Dispatcher is the selected Agent (D1379). */
  refreshToken?: string;
  /** The Intent the Dispatch submitted, which the Dispatcher passes the Agent (D1383 D). */
  intent?: Record<string, unknown>;
}

/**
 * A fresh template (its own max_active and rate) and one dispatched instance.
 * `agents` replaces the template's `allowed_recipients` Agents; naming only the
 * Dispatcher makes it a self-dispatching template (#1195). `delegation`, when
 * given, is set on the template's first ceiling entry, so the instance carries
 * a delegation right.
 */
async function dispatchInstance(
  agents?: string[],
  delegation?: AuthorityEntry["delegation"],
  /** Declarations the template is consented under, where not the shipped ones (#249). */
  templateContracts?: ReturnType<typeof contractsRequiring>,
): Promise<Instance> {
  const template = demoReconciliationTemplate(ISSUER);
  if (agents) template.recipients = { ...template.recipients, agents };
  if (delegation) template.ceiling = template.ceiling.map((e, i) => (i === 0 ? { ...e, delegation } : e));
  const consented = templateContracts ? vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(templateContracts) : undefined;
  let created: Response;
  try {
    created = await fetch(`${ISSUER}/templates`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify({ ...template, approval_event_id: `handoff-tmpl-${seq++}` }),
    });
  } finally {
    consented?.mockRestore();
  }
  const { template_id } = (await created.json()) as { template_id: string };
  const intent = { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: FAR_FUTURE };
  const res = await tokenRequest("dispatcher", dispatcherDpop, {
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id,
    mission_intent: JSON.stringify({ intent }),
    dispatch_event_id: `handoff-evt-${seq++}`,
  });
  const body = (await res.json()) as {
    access_token: string;
    mission_id: string;
    authorization_details: AuthorityEntry[];
    refresh_token?: string;
  };
  expect(res.status, JSON.stringify(body)).toBe(200);
  return {
    missionId: body.mission_id,
    token: body.access_token,
    authority: body.authorization_details,
    ...(body.refresh_token ? { refreshToken: body.refresh_token } : {}),
    intent,
  };
}

/**
 * A fresh template whose ceiling reads at two resources (payments, then
 * reports) and one instance approved for both. Its token carries only the
 * entries approved for its audience (@spec mission#token-response, D733).
 */
async function dispatchTwoResourceInstance(): Promise<Instance> {
  const payments = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } };
  const reports = { type: "mission_resource_access", resource: REPORTS, actions: ["reports:report.read"] };
  const created = await fetch(`${ISSUER}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ ...demoReconciliationTemplate(ISSUER), ceiling: [payments, reports], approval_event_id: `handoff-tmpl-${seq++}` }),
  });
  const { template_id } = (await created.json()) as { template_id: string };
  const res = await tokenRequest("dispatcher", dispatcherDpop, {
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id,
    mission_intent: JSON.stringify({
      intent: { goal: "reconcile Acme invoices against the quarterly reports", target_resources: [RESOURCE, REPORTS], expires_at: FAR_FUTURE },
    }),
    authorization_details: JSON.stringify([payments, reports]),
    dispatch_event_id: `handoff-evt-${seq++}`,
  });
  const body = (await res.json()) as { access_token: string; mission_id: string; authorization_details: AuthorityEntry[] };
  expect(res.status, JSON.stringify(body)).toBe(200);
  return { missionId: body.mission_id, token: body.access_token, authority: body.authorization_details };
}

/** Make the instance's stored lifecycle unreadable, and restore it. */
const corruptLifecycle = (missionId: string) =>
  as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", missionId);
const restoreLifecycle = (missionId: string) =>
  as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(missionId);

/** Run `request` with Date fixed at {@link FIXED_NOW_MS} (D1091). */
async function atFixedInstant<T>(request: () => Promise<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(FIXED_NOW_MS);
  try {
    return await request();
  } finally {
    vi.useRealTimers();
  }
}

/** The Dispatch Handoff exchange. */
async function handoff(
  subjectToken: string,
  extra: Record<string, string> = {},
  party: Party = "dispatcher",
  keys: Keys = dispatcherDpop,
): Promise<Response> {
  return tokenRequest(party, keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
    ...extra,
  });
}

/** The RFC 7523 redemption of a handoff grant. */
async function redeem(grant: string, party: Party = "agent", keys: Keys = agentDpop): Promise<Response> {
  return tokenRequest(party, keys, { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant });
}

/** A refresh of the instance's grant lineage as `party`, under `keys`; `extra` adds `resource` or `authorization_details`. */
async function refresh(
  refreshToken: string,
  extra: Record<string, string> = {},
  party: Party = "agent",
  keys: Keys = agentDpop,
): Promise<Response> {
  return tokenRequest(party, keys, { grant_type: "refresh_token", refresh_token: refreshToken, ...extra });
}

/** RFC 7009 revocation of `token` at the revocation endpoint this AS advertises, as `party`. */
async function revokeAtAdvertisedEndpoint(token: string, party: Party = "agent"): Promise<number> {
  const meta = (await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json()) as { revocation_endpoint?: string };
  expect(meta.revocation_endpoint).toBe(`${ISSUER}/token/revocation`);
  const res = await fetch(meta.revocation_endpoint as string, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      token,
      token_type_hint: "refresh_token",
      client_assertion: await clientAssertion(party),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  return res.status;
}

/** The stored refresh token's lineage grant, client and key. */
async function storedRefreshToken(refreshToken: string): Promise<{ grantId?: string; clientId?: string; jkt?: string; resource?: unknown } | undefined> {
  return (await as.provider.RefreshToken.find(refreshToken)) as
    | { grantId?: string; clientId?: string; jkt?: string; resource?: unknown }
    | undefined;
}

/** The narrowing exchange's parameters (@spec mission-base#exchange, #2095): `token` for one access token to RESOURCE. */
const narrowParams = (token: string): Record<string, string> => ({
  grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
  subject_token: token,
  subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
  requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
  resource: RESOURCE,
});

/** The narrowing exchange as `party`, under `keys`. */
async function narrowRequest(token: string, party: Party = "agent", keys: Keys = agentDpop): Promise<Response> {
  return tokenRequest(party, keys, narrowParams(token));
}

/** Handoff then redemption: the Agent's own token for the instance. */
async function handedOff(instance: Instance, extra: Record<string, string> = {}): Promise<string> {
  const h = await handoff(instance.token, extra);
  const hb = (await h.json()) as { access_token: string };
  expect(h.status, JSON.stringify(hb)).toBe(200);
  const r = await redeem(hb.access_token);
  const rb = (await r.json()) as { access_token: string };
  expect(r.status, JSON.stringify(rb)).toBe(200);
  return rb.access_token;
}

/** Sign `claims` with the AS token key (a grant or token this AS never minted). */
async function forge(claims: Record<string, unknown>, typ: string, exp?: number, jti?: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT(claims)
    .setProtectedHeader({ alg: TOPOLOGY.keys.asToken.alg, kid: TOPOLOGY.keys.asToken.kid, typ })
    .setIssuedAt(now)
    .setExpirationTime(exp ?? now + 120)
    .setJti(jti ?? crypto.randomUUID())
    .sign(tokenKey);
}

/**
 * Record a forged `token`'s issuance as `instance`'s delivered token records
 * its own, under the same live grant, so the token reaches the checks after
 * its standing (@spec mission-base#gating, #2095, D1383 P0).
 */
function issuedAsInstance(token: string, instance: Instance): string {
  const delivered = as.tokenIssuanceStore.resolve(ISSUER, decodeJwt(instance.token).jti as string);
  expect(delivered?.missionId).toBe(instance.missionId);
  as.tokenIssuanceStore.record({
    iss: ISSUER,
    jti: decodeJwt(token).jti as string,
    grantId: delivered?.grantId as string,
    authorizationDetails: [],
    missionId: instance.missionId,
  });
  return token;
}

/**
 * A `jti` naming this AS process (#831): a handoff grant carries its issuing
 * process's boot identity, and the redemption refuses any other, so a forged
 * grant that is to reach a later check takes the prefix of a real one.
 */
let bootPrefix: string | undefined;
async function thisProcessJti(): Promise<string> {
  if (bootPrefix === undefined) {
    const jti = decodeJwt(await grantFor(await dispatchInstance())).jti as string;
    bootPrefix = jti.slice(0, jti.indexOf(".") + 1);
    expect(bootPrefix).toMatch(/^dho_[A-Za-z0-9_-]+\.$/);
  }
  return `${bootPrefix}${crypto.randomUUID()}`;
}

/** A forged handoff grant for `missionId`, naming `clientId`. */
async function forgeGrant(
  missionId: string,
  clientId: string,
  authority: AuthorityEntry[],
  over: { aud?: string; typ?: string; exp?: number; iss?: string } = {},
): Promise<string> {
  return forge(
    {
      iss: over.iss ?? ISSUER,
      aud: over.aud ?? TOKEN_ENDPOINT,
      client_id: clientId,
      sub: "bob",
      mission: { id: missionId, issuer: ISSUER },
      authorization_details: authority,
    },
    over.typ ?? DISPATCH_HANDOFF_TYP,
    over.exp,
    await thisProcessJti(),
  );
}

const err = async (res: Response): Promise<{ status: number; error?: string; error_description?: string; mission_error?: string; mission_refusal?: string }> => ({
  status: res.status,
  ...((await res.json()) as { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string }),
});
const actionsOf = (details: unknown): string[] =>
  ((details ?? []) as Array<{ actions: string[] }>).flatMap((e) => e.actions);
/** A strict subset of `authority`: its first action only. */
const narrowOf = (authority: AuthorityEntry[]): AuthorityEntry[] => {
  const first = authority[0] as AuthorityEntry;
  return [{ ...first, actions: [first.actions[0] as string] }];
};
const contain = (missionId: string, remove: Array<{ resource: string; actions?: string[] }>) =>
  as.kernel.contain(missionId, {
    event: {
      type: "tainted_read",
      source: "https://siem.example/detections",
      observed_at: new Date().toISOString(),
      event_id: `handoff-contain-${seq++}`,
    },
    remove,
  });

/** The token endpoint's DPoP replay cache, switchable to full (#1173). */
const replay = switchableDpopReplay();

beforeAll(async () => {
  const { alg } = TOPOLOGY.keys.asToken;
  const tokenKeys = await generateKeyPair(alg, { extractable: true });
  tokenKey = tokenKeys.privateKey;
  const intruderKeys = await generateKeyPair("ES256", { extractable: true });
  as = await buildAuthorizationServer({
    // @spec #1173 (D375): switchable to full for the cache-bound cases.
    dpopProofReplay: replay,
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    testTokenSigningJwk: (await exportJWK(tokenKeys.privateKey)) as JWK,
    authoritySource: {
      effectiveAuthoritySet: (record) => {
        if (sourceOutage !== undefined) throw new SourceUnavailableError(sourceOutage);
        return as.kernel.effectiveAuthoritySet(record);
      },
    },
    testClients: [
      {
        client_id: INTRUDER_ID,
        client_name: "Handoff intruder (registered for both grants)",
        grant_types: [CHILD_JWT_BEARER_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(intruderKeys.publicKey)), kid: clientKids.intruder, alg: "ES256" }] },
        authorization_details_types: ["mission_resource_access"],
      },
    ],
  });
  asServer = as.provider.listen(PORT);
  clientKeys.dispatcher = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  clientKeys.agent = (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey;
  clientKeys.intruder = intruderKeys.privateKey;
  dispatcherDpop = await generateKeyPair("ES256", { extractable: true });
  agentDpop = await generateKeyPair("ES256", { extractable: true });
  otherDpop = await generateKeyPair("ES256", { extractable: true });
  dispatcherJkt = await calculateJwkThumbprint(await exportJWK(dispatcherDpop.publicKey));
  agentJkt = await calculateJwkThumbprint(await exportJWK(agentDpop.publicKey));
});

afterAll(() => {
  asServer?.close();
});

describe("Dispatch Handoff: the handoff to the selected Agent and its continuation (@spec mission-template#dispatch-handoff)", () => {

  it("the Dispatcher's handoff grant names the Agent; the Agent redeems it with its own key for an access token and the first refresh token of the instance's grant lineage, refreshes the lineage, then narrows its token", async () => {
    const instance = await dispatchInstance();
    const before = as.kernel.get(instance.missionId);
    expect(before?.client_id).toBe(AGENT_ID);
    expect(before?.template).toBeDefined();
    // @spec mission-template#grant-type (#2095, D1379): the Dispatch binds no
    // grant to an instance whose selected Agent is another client.
    expect(before?.grant_id ?? undefined).toBeUndefined();

    const h = await handoff(instance.token);
    const hb = (await h.json()) as { access_token: string; issued_token_type?: string; token_type?: string; expires_in?: number };
    expect(h.status, JSON.stringify(hb)).toBe(200);
    expect(hb.issued_token_type).toBe(DISPATCH_HANDOFF_TOKEN_TYPE);
    expect(hb.token_type).toBe("N_A");
    // @spec mission-template#dispatch-handoff (#1589): the exchange returns the handoff grant and no refresh token.
    expect((hb as { refresh_token?: string }).refresh_token).toBeUndefined();
    expect(h.headers.get("cache-control")).toContain("no-store");

    // The grant: its own typ, aud = this AS's token endpoint, client_id = the
    // Agent (the recorded client_id), the instance's mission claim, short-lived.
    expect(decodeProtectedHeader(hb.access_token).typ).toBe(DISPATCH_HANDOFF_TYP);
    const grant = decodeJwt(hb.access_token);
    expect(grant.iss).toBe(ISSUER);
    expect(grant.aud).toBe(TOKEN_ENDPOINT);
    expect(grant.client_id).toBe(AGENT_ID);
    // @spec mission-base#another-client (D1386): bound to the Agent it names,
    // never to the key of the Dispatcher's proof.
    expect(grant.cnf).toBeUndefined();
    expect(grant.sub).toBe(before?.subject.sub);
    expect((grant.mission as { id?: string }).id).toBe(instance.missionId);
    expect(grant.authorization_details).toEqual(instance.authority);
    expect((grant.exp as number) - (grant.iat as number)).toBeLessThanOrEqual(MAX_DISPATCH_HANDOFF_LIFETIME_S);
    expect((grant.exp as number) * 1000).toBeLessThanOrEqual(Date.parse(before?.expires_at as string));
    // The exchange is one counted derivation from the instance (#1648, D764).
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe((before?.derivation_count ?? 0) + 1);
    // The handoff grant establishes no grant lineage: the instance still has none.
    expect(as.kernel.get(instance.missionId)?.grant_id ?? undefined).toBeUndefined();

    const indexed = vi.spyOn(as.kernel.missionBoundGrants, "record");
    let r: Response;
    let accessGrantId: string | undefined;
    try {
      r = await redeem(hb.access_token);
      accessGrantId = indexed.mock.calls
        .map(([entry]) => entry)
        .find((entry) => entry.kind === "dispatch-handoff" && entry.missionId === instance.missionId)?.grantId;
    } finally {
      indexed.mockRestore();
    }
    const rb = (await r.json()) as {
      access_token: string;
      token_type?: string;
      refresh_token?: string;
      scope?: string;
      authorization_details?: unknown;
      mission_id?: string;
      mission_expires_at?: string;
    };
    expect(r.status, JSON.stringify(rb)).toBe(200);
    expect(rb.token_type).toBe("DPoP");
    const agentToken = decodeJwt(rb.access_token);
    expect(agentToken.client_id).toBe(AGENT_ID);
    // @spec mission-template#dispatch-handoff (#2095, D1378): the Mission
    // Issuer assigns the audience from the handed-off authority, its first
    // entry's resource, never the Agent's own client_id.
    expect(agentToken.aud).toBe((grant.authorization_details as AuthorityEntry[])[0]?.resource);
    expect(agentToken.aud).toBe(RESOURCE);
    expect((agentToken.cnf as { jkt?: string }).jkt).toBe(agentJkt);
    expect((agentToken.cnf as { jkt?: string }).jkt).not.toBe(dispatcherJkt);
    expect((agentToken.mission as { id?: string }).id).toBe(instance.missionId);
    expect(rb.authorization_details).toEqual(instance.authority);
    // @spec mission#scope-projection: payments is an authorization_details
    // audience, so the redeemed Mission-bound token carries no `scope`.
    expect(rb.scope).toBeUndefined();
    expect(agentToken.scope).toBeUndefined();
    // The redemption counts one more.
    const after = as.kernel.get(instance.missionId);
    expect(after?.derivation_count).toBe((before?.derivation_count ?? 0) + 2);

    // @spec mission-template#dispatch-handoff, mission-base#token-response
    // (#2095, D1379): the redemption starts the instance's grant lineage, whose
    // client is the Agent: a refresh token of the instance's own grant, issued
    // to the Agent and bound to its key, with the Mission members.
    expect(rb.mission_id).toBe(instance.missionId);
    expect(rb.mission_expires_at).toBe(after?.expires_at);
    expect(typeof rb.refresh_token).toBe("string");
    const lineage = after?.grant_id as string;
    expect(typeof lineage).toBe("string");
    expect(as.kernel.findByGrant(lineage)?.id).toBe(instance.missionId);
    const stored = await storedRefreshToken(rb.refresh_token as string);
    expect(stored?.grantId).toBe(lineage);
    expect(stored?.clientId).toBe(AGENT_ID);
    expect(stored?.jkt).toBe(agentJkt);
    expect(stored?.resource).toBe(RESOURCE);
    // @spec mission#mission-bound-tokens (D1379 (4)): the lineage's Grant and
    // the access token's own Grant both live until the instance's expires_at.
    const grantEnd = Math.ceil(Date.parse(after?.expires_at as string) / 1000);
    expect(typeof accessGrantId).toBe("string");
    expect(accessGrantId).not.toBe(lineage);
    for (const id of [lineage, accessGrantId as string]) {
      expect(((await as.provider.Grant.find(id)) as { exp?: number } | undefined)?.exp).toBe(grantEnd);
    }

    // The Agent refreshes the lineage under its own key: an access token for
    // the instance, counted once more.
    const refreshed = await refresh(rb.refresh_token as string);
    const fb = (await refreshed.json()) as { access_token?: string; token_type?: string; authorization_details?: unknown };
    expect(refreshed.status, JSON.stringify(fb)).toBe(200);
    expect(fb.token_type).toBe("DPoP");
    const refreshedToken = decodeJwt(fb.access_token as string);
    expect(refreshedToken.aud).toBe(RESOURCE);
    expect(refreshedToken.client_id).toBe(AGENT_ID);
    expect((refreshedToken.cnf as { jkt?: string }).jkt).toBe(agentJkt);
    expect((refreshedToken.mission as { id?: string }).id).toBe(instance.missionId);
    expect(fb.authorization_details).toEqual(instance.authority);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe((before?.derivation_count ?? 0) + 3);
    expect(as.kernel.get(instance.missionId)?.grant_id).toBe(lineage);

    // The Agent continues as the approved agent: one narrowing exchange of its
    // own token, for the instance, under its own key, counted once more.
    const narrowed = await narrowRequest(fb.access_token as string);
    const nb = (await narrowed.json()) as { access_token?: string; refresh_token?: string; authorization_details?: unknown };
    expect(narrowed.status, JSON.stringify(nb)).toBe(200);
    expect(nb.refresh_token).toBeUndefined();
    const narrowedToken = decodeJwt(nb.access_token as string);
    expect(narrowedToken.aud).toBe(RESOURCE);
    expect(narrowedToken.client_id).toBe(AGENT_ID);
    expect((narrowedToken.cnf as { jkt?: string }).jkt).toBe(agentJkt);
    expect((narrowedToken.mission as { id?: string }).id).toBe(instance.missionId);
    expect(nb.authorization_details).toEqual(instance.authority);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe((before?.derivation_count ?? 0) + 4);
  });

  it("the Dispatcher still cannot continue the instance itself: the narrowing exchange stays open only to the approved agent", async () => {
    const instance = await dispatchInstance();
    const before = as.kernel.get(instance.missionId)?.derivation_count;
    const res = await err(await narrowRequest(instance.token, "dispatcher", dispatcherDpop));
    expect(res.status).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("open only to the Mission's approved agent");
    expect(res.mission_error).toBeUndefined();
    expect(res.mission_refusal).toBeUndefined();
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
  });

  it("the recipient comes from the record, never the request: an `audience` naming another client changes nothing", async () => {
    const instance = await dispatchInstance();
    const h = await handoff(instance.token, { audience: INTRUDER_ID });
    const hb = (await h.json()) as { access_token: string };
    expect(h.status, JSON.stringify(hb)).toBe(200);
    expect(decodeJwt(hb.access_token).client_id).toBe(AGENT_ID);
    expect(decodeJwt(hb.access_token).aud).toBe(TOKEN_ENDPOINT);
  });

  it("relays no authority_hash the presented token carries: the handoff grant's Mission claim omits it and the parent member's, keeps every other member unchanged, and the grant redeems (@spec mission-template#handoff-grant, commitments#disclosure, #2095)", async () => {
    const instance = await dispatchInstance();
    const { iat: _iat, exp: _exp, jti: _jti, ...delivered } = decodeJwt(instance.token);
    const parent = { id: "msn_parent", issuer: ISSUER, authority_hash: "sha-256:parent", depth: 1, cascade_mode: "immediate" };
    const inbound = {
      ...(delivered.mission as Record<string, unknown>),
      authority_hash: "sha-256:instance",
      parent,
    };
    const token = issuedAsInstance(await forge({ ...delivered, mission: inbound }, "at+jwt"), instance);
    // The presented token carries both commitments.
    expect(decodeJwt(token).mission).toEqual(inbound);

    const h = await handoff(token);
    const hb = (await h.json()) as { access_token: string };
    expect(h.status, JSON.stringify(hb)).toBe(200);
    const { authority_hash: _instanceHash, parent: _parent, ...rest } = inbound;
    const { authority_hash: _parentHash, ...lineage } = parent;
    expect(rest.id).toBe(instance.missionId);
    expect(decodeJwt(hb.access_token).mission).toEqual({ ...rest, parent: lineage });

    const r = await redeem(hb.access_token);
    const rb = (await r.json()) as { access_token?: string };
    expect(r.status, JSON.stringify(rb)).toBe(200);
  });
});

describe("the Dispatch Handoff redemption's audience on an instance approved for two resources (@spec mission-template#dispatch-handoff, mission#token-response, #2095, D1378)", () => {
  it("the redeemed token's audience is the first handed-off entry's resource and it carries only that resource's entries; a narrowing of it to the instance's other resource is refused invalid_target", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchTwoResourceInstance();
      const record = as.kernel.get(instance.missionId) as MissionRecord;
      expect(new Set(record.authority_set.map((e) => e.resource))).toEqual(new Set([RESOURCE, REPORTS]));

      const grant = await grantFor(instance);
      const handedOff = decodeJwt(grant).authorization_details as AuthorityEntry[];
      expect(handedOff[0]?.resource).toBe(RESOURCE);
      const r = await redeem(grant);
      const rb = (await r.json()) as { access_token: string; authorization_details?: AuthorityEntry[] };
      expect(r.status, JSON.stringify(rb)).toBe(200);
      const agentToken = decodeJwt(rb.access_token);
      expect(agentToken.aud).toBe(RESOURCE);
      expect((agentToken.cnf as { jkt?: string }).jkt).toBe(agentJkt);
      const carried = agentToken.authorization_details as AuthorityEntry[];
      expect(carried.length).toBeGreaterThan(0);
      expect(carried.map((e) => e.resource)).toEqual(carried.map(() => RESOURCE));
      expect(rb.authorization_details).toEqual(carried);

      const before = as.kernel.get(instance.missionId)?.derivation_count;
      const toReports = await tokenRequest("agent", agentDpop, { ...narrowParams(rb.access_token), resource: REPORTS });
      const body = (await toReports.json()) as Record<string, unknown>;
      expect(toReports.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_target");
      expect(body).not.toHaveProperty("access_token");
      expect(body).not.toHaveProperty("mission_error");
      expect(body).not.toHaveProperty("mission_refusal");
      expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    });
  });

  it.each([
    ["payments first", [RESOURCE, REPORTS]],
    ["reports first", [REPORTS, RESOURCE]],
  ] as const)(
    "a handoff grant naming both resources' entries (%s) is redeemed for its first entry's resource alone: the other resource's entries are not carried",
    async (_label, order) => {
      await atFixedInstant(async () => {
        const instance = await dispatchTwoResourceInstance();
        const record = as.kernel.get(instance.missionId) as MissionRecord;
        const both = order.flatMap((resource) => record.authority_set.filter((e) => e.resource === resource));
        expect(new Set(both.map((e) => e.resource))).toEqual(new Set([RESOURCE, REPORTS]));
        const r = await redeem(await forgeGrant(instance.missionId, AGENT_ID, both));
        const rb = (await r.json()) as { access_token: string; authorization_details?: AuthorityEntry[] };
        expect(r.status, JSON.stringify(rb)).toBe(200);
        const agentToken = decodeJwt(rb.access_token);
        expect(agentToken.aud).toBe(order[0]);
        const expected = both.filter((e) => e.resource === order[0]);
        expect(agentToken.authorization_details).toEqual(expected);
        expect(rb.authorization_details).toEqual(expected);
      });
    },
  );
});

describe("the instance's grant lineage starts at the Dispatch Handoff redemption (@spec mission-template#dispatch-handoff, mission-base#token-response, mission-base#lifecycle, #2095, D1379)", () => {
  type Redeemed = {
    access_token: string;
    refresh_token?: string;
    authorization_details?: AuthorityEntry[];
    mission_id?: string;
    mission_intent_hash?: string;
    mission_subject?: { iss?: string; sub?: string };
  };
  type Refreshed = { access_token?: string; error?: string; authorization_details?: AuthorityEntry[] };
  const countOf = (missionId: string): number | undefined => as.kernel.get(missionId)?.derivation_count;
  /** Hand `instance` off and redeem the grant: the redemption's body. */
  const redeemed = async (instance: Instance, extra: Record<string, string> = {}): Promise<Redeemed> => {
    const r = await redeem(await grantFor(instance, extra));
    const rb = (await r.json()) as Redeemed;
    expect(r.status, JSON.stringify(rb)).toBe(200);
    expect(typeof rb.refresh_token).toBe("string");
    return rb;
  };

  it("binds a signed task to its Dispatcher, Agent, Mission, grant and the account the task configures", async () => {
    // Application channel only. The Agent pins the Dispatcher's public key.
    // No OAuth parameter carries the task and no response supplies its expectations.
    // The account is the one the Dispatcher's own task configuration names, never
    // the Dispatch response's mission_subject: relaying the issuer's confirmation
    // would establish no independent expectation (@spec mission-template#dispatch-handoff).
    // The Agent's checks below are this test's model of an Agent; only the
    // redemption response is the authorization server's behaviour.
    const channel = await generateKeyPair("ES256");
    const impostor = await generateKeyPair("ES256");
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    const digest = (value: string) => createHash("sha256").update(value).digest("base64url");
    const sign = (overrides = {}, key = channel.privateKey) => new SignJWT({
      issuer: ISSUER, id: instance.missionId, intent: instance.intent, credential: digest(grant),
      account: { iss: ISSUER, sub: "bob" }, ...overrides,
    }).setProtectedHeader({ alg: "ES256", typ: "example-task+jwt" })
      .setIssuer(clientIds.dispatcher).setAudience(AGENT_ID).setIssuedAt().setExpirationTime("1m").sign(key);
    const receive = async (task: string, credential: string) => {
      const { payload } = await jwtVerify(task, channel.publicKey, {
        algorithms: ["ES256"], typ: "example-task+jwt", issuer: clientIds.dispatcher,
        audience: AGENT_ID, requiredClaims: ["exp", "iat"],
      });
      const account = payload.account as { iss?: string; sub?: string } | undefined;
      if (payload.issuer !== ISSUER || !payload.id || !payload.intent || payload.credential !== digest(credential) ||
          account?.iss !== ISSUER || !account.sub) throw new Error("unbound task");
      const expectedHash = intentHash(ISSUER, payload.intent as JsonValue);
      return (body: Redeemed) => {
        if (body.mission_id !== payload.id || body.mission_intent_hash !== expectedHash ||
            body.mission_subject?.iss !== account.iss || body.mission_subject?.sub !== account.sub) {
          throw new Error("unconfirmed task");
        }
        return body.access_token;
      };
    };
    const signed = await sign();
    await expect(receive(await sign({}, impostor.privateKey), grant)).rejects.toThrow();
    await expect(receive(await sign({ account: undefined }), grant)).rejects.toThrow("unbound task");
    await expect(receive(await sign({ issuer: "elsewhere" }), grant)).rejects.toThrow("unbound task");
    await expect(receive(signed, "substituted")).rejects.toThrow("unbound task");
    const check = await receive(signed, grant);
    const result = await redeem(grant);
    expect(result.status).toBe(200);
    const body = await result.json() as Redeemed;
    expect(check(body)).toBeTruthy();
    for (const changed of [
      { mission_id: "other" }, { mission_intent_hash: "wrong" }, { mission_subject: { iss: ISSUER, sub: "alice" } },
      { mission_subject: undefined }, { mission_intent_hash: undefined },
    ]) expect(() => check({ ...body, ...changed } as Redeemed)).toThrow("unconfirmed task");
  });

  it("the Agent's RFC 7009 revocation of the lineage's refresh token at the advertised revocation endpoint ends the instance revoked; the refresh token then refreshes nothing", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const rb = await redeemed(instance);
      expect(as.kernel.get(instance.missionId)?.state).toBe("active");
      expect(await revokeAtAdvertisedEndpoint(rb.refresh_token as string)).toBe(200);
      expect(as.kernel.get(instance.missionId)?.state).toBe("terminated");
      expect(as.kernel.get(instance.missionId)?.termination?.reason).toBe("revoked");
      const after = await refresh(rb.refresh_token as string);
      const body = (await after.json()) as Refreshed;
      expect(after.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_grant");
      expect(body.access_token).toBeUndefined();
    });
  });

  it("the Agent's revocation of the lineage whose revoke commit fails still ends the instance under every grant bound to it: the Dispatcher's delivered token, under its own delivery grant, hands off nothing further, a handoff grant issued before the revocation redeems nothing, and the lineage refresh token refreshes nothing; nothing is counted, and the next read commits the instance revoked (D1383 P0)", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const deliveryGrant = as.tokenIssuanceStore.resolve(ISSUER, decodeJwt(instance.token).jti as string)?.grantId as string;
      expect(as.kernel.missionBoundGrants.resolve(deliveryGrant)?.kind).toBe("dispatch-delivery");
      const rb = await redeemed(instance);
      expect(as.kernel.get(instance.missionId)?.grant_id).not.toBe(deliveryGrant);
      const earlier = await grantFor(instance);
      const count = countOf(instance.missionId);
      const transition = vi.spyOn(as.kernel, "transition").mockImplementationOnce(() => {
        throw new Error("injected: the revoke commit cannot be written");
      });
      try {
        expect(await revokeAtAdvertisedEndpoint(rb.refresh_token as string)).toBe(200);
        expect(transition).toHaveBeenCalledTimes(1);
      } finally {
        transition.mockRestore();
      }
      expect(await as.provider.Grant.find(deliveryGrant)).toBeDefined();

      const again = await err(await handoff(instance.token));
      expect(again.status).toBe(400);
      expect(again.mission_error).toBe("revoked");
      const late = await err(await redeem(earlier));
      expect(late.status).toBe(400);
      expect(late.mission_error).toBe("revoked");
      const after = await err(await refresh(rb.refresh_token as string));
      expect(after.status).toBe(400);
      expect(after.error).toBe("invalid_grant");
      expect(countOf(instance.missionId)).toBe(count);
      expect(as.kernel.currentRecord(instance.missionId)?.termination?.reason).toBe("revoked");
      expect(as.kernel.get(instance.missionId)?.state).toBe("terminated");
    });
  });

  it("a Dispatcher's delivered token whose delivery grant no longer exists hands off nothing while the instance is active: refused invalid_request with neither Mission member (@spec mission-base#exchange step 5, D1383 P0 and A)", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const deliveryGrant = as.tokenIssuanceStore.resolve(ISSUER, decodeJwt(instance.token).jti as string)?.grantId as string;
      await as.provider.Grant.adapter.destroy(deliveryGrant);
      const refused = await err(await handoff(instance.token));
      expect(refused.status).toBe(400);
      expect(refused.error).toBe("invalid_request");
      expect(refused.error_description).toBe("the presented token's grant is no longer valid");
      expect(refused.mission_error).toBeUndefined();
      expect(refused.mission_refusal).toBeUndefined();
      expect(as.kernel.currentRecord(instance.missionId)?.state).toBe("active");
    });
  });

  it("after a narrower handoff, the redeemed token carries only the handed-off authority, while a refresh of the lineage is issued the instance's whole Approved Authority, asked for or not, and is refused beyond it", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const narrow = narrowOf(instance.authority);
      expect(actionsOf(instance.authority).length).toBeGreaterThan(actionsOf(narrow).length);
      const rb = await redeemed(instance, { authorization_details: JSON.stringify(narrow) });
      expect(actionsOf(rb.authorization_details)).toEqual(actionsOf(narrow));
      expect(actionsOf(decodeJwt(rb.access_token).authorization_details)).toEqual(actionsOf(narrow));

      // @spec mission-template#dispatch-handoff (D1379 (2), H1): the refresh is
      // bounded by the instance's Approved Authority, not the handed-off subset.
      const whole = await refresh(rb.refresh_token as string);
      const wb = (await whole.json()) as Refreshed;
      expect(whole.status, JSON.stringify(wb)).toBe(200);
      expect(wb.authorization_details).toEqual(instance.authority);
      expect(decodeJwt(wb.access_token as string).authorization_details).toEqual(instance.authority);
      const asked = await refresh(rb.refresh_token as string, { authorization_details: JSON.stringify(instance.authority) });
      const ab = (await asked.json()) as Refreshed;
      expect(asked.status, JSON.stringify(ab)).toBe(200);
      expect(ab.authorization_details).toEqual(instance.authority);

      // Beyond the Approved Authority: an action the instance was never approved for.
      const first = instance.authority[0] as AuthorityEntry;
      expect(actionsOf(instance.authority)).not.toContain("payments:remittance.send");
      const before = countOf(instance.missionId);
      const beyond = await refresh(rb.refresh_token as string, {
        authorization_details: JSON.stringify([{ ...first, actions: ["payments:remittance.send"] }]),
      });
      const bb = (await beyond.json()) as Refreshed;
      expect(beyond.status, JSON.stringify(bb)).toBe(400);
      expect(bb.error).toBe("invalid_authorization_details");
      expect(bb.access_token).toBeUndefined();
      expect(countOf(instance.missionId)).toBe(before);
    });
  });

  it("on an instance approved for two resources, the redeemed lineage's refresh token records both, a refresh naming the redeemed resource (RFC 8707) is issued that resource's entries alone, and a refresh naming none is refused invalid_target", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchTwoResourceInstance();
      const record = as.kernel.get(instance.missionId) as MissionRecord;
      expect(new Set(record.authority_set.map((e) => e.resource))).toEqual(new Set([RESOURCE, REPORTS]));
      const rb = await redeemed(instance);
      expect(decodeJwt(rb.access_token).aud).toBe(RESOURCE);
      const stored = await storedRefreshToken(rb.refresh_token as string);
      expect(new Set(stored?.resource as string[])).toEqual(new Set([RESOURCE, REPORTS]));

      const before = countOf(instance.missionId) as number;
      const res = await refresh(rb.refresh_token as string, { resource: RESOURCE });
      const body = (await res.json()) as Refreshed;
      expect(res.status, JSON.stringify(body)).toBe(200);
      const token = decodeJwt(body.access_token as string);
      expect(token.aud).toBe(RESOURCE);
      expect((token.cnf as { jkt?: string }).jkt).toBe(agentJkt);
      const expected = record.authority_set.filter((e) => e.resource === RESOURCE);
      expect(token.authorization_details).toEqual(expected);
      expect(body.authorization_details).toEqual(expected);
      // Every lineage refresh is one counted derivation.
      expect(countOf(instance.missionId)).toBe(before + 1);

      // With several resources, a refresh names the one it needs.
      const unnamed = await refresh(rb.refresh_token as string);
      const ub = (await unnamed.json()) as Refreshed;
      expect(unnamed.status, JSON.stringify(ub)).toBe(400);
      expect(ub.error).toBe("invalid_target");
      expect(ub.access_token).toBeUndefined();
      expect(countOf(instance.missionId)).toBe(before + 1);
    });
  });

  it("on an instance approved for two resources, one of them the scope-only reports resource, the redeemed lineage's refresh token records the scope the instance's authority projects to, and a refresh naming each resource is issued that resource's token: reports with its scope, payments with its entries alone (N-Q3, design-q2 L6)", async () => {
    await atFixedInstant(async () => {
      type Issued = { access_token?: string; refresh_token?: string; scope?: string; authorization_details?: AuthorityEntry[] };
      const instance = await dispatchTwoResourceInstance();
      const record = as.kernel.get(instance.missionId) as MissionRecord;
      const rb = await redeemed(instance);
      // The redeemed token is for payments, an authorization_details audience: it carries no scope.
      expect(decodeJwt(rb.access_token).aud).toBe(RESOURCE);
      expect(decodeJwt(rb.access_token).scope).toBeUndefined();
      // @spec mission#scope-projection (design-q2 L6): the lineage's refresh
      // token records every value the instance's authority projects to.
      const stored = (await as.provider.RefreshToken.find(rb.refresh_token as string)) as { scope?: string; resource?: unknown } | undefined;
      expect(new Set([stored?.resource].flat())).toEqual(new Set([RESOURCE, REPORTS]));
      expect(stored?.scope).toBe("reports.read");

      let presented = rb.refresh_token as string;
      for (const resource of [REPORTS, RESOURCE]) {
        const before = countOf(instance.missionId) as number;
        const res = await refresh(presented, { resource });
        const body = (await res.json()) as Issued;
        expect(res.status, `${resource}: ${JSON.stringify(body)}`).toBe(200);
        const token = decodeJwt(body.access_token as string);
        expect(token.aud, resource).toBe(resource);
        expect((token.cnf as { jkt?: string }).jkt, resource).toBe(agentJkt);
        expect((token.mission as { id?: string }).id, resource).toBe(instance.missionId);
        const expected = record.authority_set.filter((e) => e.resource === resource);
        expect(token.authorization_details, resource).toEqual(expected);
        expect(body.authorization_details, resource).toEqual(expected);
        if (resource === REPORTS) {
          expect(token.scope, resource).toBe("reports.read");
          expect(body.scope, resource).toBe("reports.read");
        } else {
          expect(token.scope, resource).toBeUndefined();
          expect(body, resource).not.toHaveProperty("scope");
        }
        // Every lineage refresh is one counted derivation.
        expect(countOf(instance.missionId), resource).toBe(before + 1);
        if (typeof body.refresh_token === "string") presented = body.refresh_token;
      }
    });
  });

  it("a redemption that fails after binding the instance's lineage leaves it bound: the retry of the same grant reuses it, counted once, and its refresh token refreshes the instance", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const grant = await grantFor(instance);
      const before = countOf(instance.missionId) as number;
      const save = vi
        .spyOn(as.provider.RefreshToken.prototype as unknown as { save(): Promise<string> }, "save")
        .mockRejectedValueOnce(new Error("injected refresh token save failure"));
      let failed: Response;
      try {
        failed = await redeem(grant);
      } finally {
        save.mockRestore();
      }
      expect(failed.status).toBe(500);
      expect(((await failed.json()) as Record<string, unknown>).access_token).toBeUndefined();
      const lineage = as.kernel.get(instance.missionId)?.grant_id as string;
      expect(typeof lineage).toBe("string");

      const r = await redeem(grant);
      const rb = (await r.json()) as Redeemed;
      expect(r.status, JSON.stringify(rb)).toBe(200);
      expect(as.kernel.get(instance.missionId)?.grant_id).toBe(lineage);
      expect((await storedRefreshToken(rb.refresh_token as string))?.grantId).toBe(lineage);
      expect(countOf(instance.missionId)).toBe(before + 1);
      const res = await refresh(rb.refresh_token as string);
      const body = (await res.json()) as Refreshed;
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect((decodeJwt(body.access_token as string).mission as { id?: string }).id).toBe(instance.missionId);
    });
  });

  it("a later redemption issues another refresh token of the same lineage, never a second lineage, confirms the instance's Intent and Subject as the first did, and both refresh the instance", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const first = await redeemed(instance);
      const lineage = as.kernel.get(instance.missionId)?.grant_id as string;
      expect(typeof lineage).toBe("string");
      const before = countOf(instance.missionId) as number;
      const later = await redeemed(instance);
      expect(later.refresh_token).not.toBe(first.refresh_token);
      // @spec mission-template#dispatch-handoff (D1383 D): each redemption
      // confirms the Intent the Dispatch submitted and the instance's
      // Subject, so an Agent that missed the first response confirms both
      // from the later one.
      const record = as.kernel.get(instance.missionId) as MissionRecord;
      for (const body of [first, later]) {
        expect(body.mission_intent_hash).toBe(intentHash(ISSUER, instance.intent as JsonValue));
        expect(body.mission_subject).toEqual({ iss: ISSUER, sub: record.subject.sub });
      }
      // The handoff exchange and the redemption each count once.
      expect(countOf(instance.missionId)).toBe(before + 2);
      expect(as.kernel.get(instance.missionId)?.grant_id).toBe(lineage);
      for (const rt of [first.refresh_token, later.refresh_token] as string[]) {
        expect((await storedRefreshToken(rt))?.grantId).toBe(lineage);
        const res = await refresh(rt);
        const body = (await res.json()) as Refreshed;
        expect(res.status, JSON.stringify(body)).toBe(200);
        expect((decodeJwt(body.access_token as string).mission as { id?: string }).id).toBe(instance.missionId);
      }
    });
  });
});

describe("Dispatch Handoff: selection by token type (@spec mission-template#handoff-request, mission-base#exchange-types, #2095, D1386)", () => {
  it("the handoff token type is requested from an access token alone: any other subject_token_type is refused invalid_request, issuing and counting nothing", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const before = as.kernel.get(instance.missionId)?.derivation_count;
      for (const type of [DESIGNATION_TOKEN_TYPE, JWT_TOKEN_TYPE, DISPATCH_HANDOFF_TOKEN_TYPE]) {
        const res = await err(await handoff(instance.token, { subject_token_type: type }));
        expect(res.status, type).toBe(400);
        expect(res.error, type).toBe("invalid_request");
        expect(res.error_description, type).toContain("requested with an access token as subject_token");
        expect(res.mission_error, type).toBeUndefined();
        expect(res.mission_refusal, type).toBeUndefined();
      }
      expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    });
  });

  it("every conflicting selector is refused invalid_request and never falls through to its own exchange", async () => {
    const instance = await dispatchInstance();
    const values: Record<(typeof DISPATCH_HANDOFF_CONFLICTS)[number], string> = {
      request_refresh_token: "true",
      mission_intent: JSON.stringify({ intent: { goal: "child", target_resources: [RESOURCE], expires_at: FAR_FUTURE } }),
      child_actor: JSON.stringify({ sub: AGENT_ID, sub_profile: "ai_agent" }),
      parent: instance.missionId,
      creation_request_id: crypto.randomUUID(),
      carryover_replacement: "mis_none",
      actor_token: "x.y.z",
    };
    const before = as.kernel.get(instance.missionId);
    for (const name of DISPATCH_HANDOFF_CONFLICTS) {
      const res = await err(await handoff(instance.token, { [name]: values[name] }));
      expect(res.status, name).toBe(400);
      expect(res.error, name).toBe("invalid_request");
      expect(res.error_description, name).toContain(`cannot be combined with ${name}`);
    }
    // A full child-creation request plus the selector creates no child.
    const full = await err(
      await handoff(instance.token, {
        mission_intent: values.mission_intent,
        child_actor: values.child_actor,
        creation_request_id: crypto.randomUUID(),
        authorization_details: JSON.stringify(narrowOf(instance.authority)),
      }),
    );
    expect(full.error).toBe("invalid_request");
    expect(as.kernel.findChildren(instance.missionId)).toHaveLength(0);
    // Nothing was counted: no child, no handoff grant.
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before?.derivation_count);
  });

  it("the retired mission_dispatch_handoff parameter selects nothing: a jwt request carrying it is child creation's, refused for child creation's own missing parameters", async () => {
    await atFixedInstant(async () => {
      // @spec mission-template#handoff-request (#2095, D1386): the token type
      // alone selects the handoff; the unregistered parameter is ignored
      // (RFC 6749 Section 3.2), so nothing is created and nothing is counted.
      const instance = await dispatchInstance();
      const before = as.kernel.get(instance.missionId)?.derivation_count;
      const res = await err(
        await handoff(instance.token, { requested_token_type: JWT_TOKEN_TYPE, mission_dispatch_handoff: "true" }),
      );
      expect(res.status).toBe(400);
      expect(res.error).toBe("invalid_request");
      expect(res.error_description).not.toContain("mission_dispatch_handoff");
      expect(res.error_description).toContain("creation_request_id");
      expect(as.kernel.findChildren(instance.missionId)).toHaveLength(0);
      expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    });
  });

  it("a handoff grant is never a subject_token: presented under its own type, or as an access token, it is refused invalid_request and stays redeemable", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const grant = ((await (await handoff(instance.token)).json()) as { access_token: string }).access_token;
      const asOwnType = await err(
        await tokenRequest("agent", agentDpop, {
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: grant,
          subject_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
          requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          resource: RESOURCE,
        }),
      );
      expect(asOwnType.error).toBe("invalid_request");
      expect(asOwnType.error_description).toContain("never as a subject_token");
      const asAccessToken = await err(
        await tokenRequest("agent", agentDpop, {
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: grant,
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          resource: RESOURCE,
        }),
      );
      expect(asAccessToken.status).toBe(400);
      expect(asAccessToken.error).toBe("invalid_request");
      expect(asAccessToken.access_token).toBeUndefined();
      expect((await redeem(grant)).status).toBe(200);
    });
  });

  it("a requested scope is refused: the grant carries authority, not scope", async () => {
    const instance = await dispatchInstance();
    const res = await err(await handoff(instance.token, { scope: "openid" }));
    expect(res.status).toBe(400);
    expect(res.error).toBe("invalid_scope");
  });
});

describe("Dispatch Handoff: exchange refusals (@spec mission-template#dispatch-handoff steps 1-5)", () => {
  it("wrong key: a DPoP proof under any key but the instance token's is refused invalid_request with neither Mission member (D1383 A)", async () => {
    const instance = await dispatchInstance();
    const res = await err(await handoff(instance.token, {}, "dispatcher", otherDpop));
    expect(res.error).toBe("invalid_request");
    expect(res.mission_error).toBeUndefined();
    expect(res.mission_refusal).toBeUndefined();
    expect(res.error_description).toContain("does not match the subject_token confirmation key");
  });

  it("wrong client: a client other than the one the token was issued to is refused invalid_request with neither Mission member, even with the key (D1383 A)", async () => {
    const instance = await dispatchInstance();
    const res = await err(await handoff(instance.token, {}, "agent", dispatcherDpop));
    expect(res.error).toBe("invalid_request");
    expect(res.mission_error).toBeUndefined();
    expect(res.mission_refusal).toBeUndefined();
    expect(res.error_description).toContain("not issued to the authenticated client");
  });

  it("a Mission without template lineage is refused invalid_request with neither Mission member (D1383 A)", async () => {
    const plain = as.kernel.approve({
      intent: { goal: "plain", target_resources: [RESOURCE], expires_at: FAR_FUTURE } as never,
      subject: { iss: ISSUER, sub: "alice" },
      approver: { iss: ISSUER, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: `handoff-plain-${seq++}`,
    });
    const token = await forge(
      {
        iss: ISSUER,
        aud: RESOURCE,
        client_id: "ap-agent",
        sub: "alice",
        mission: { id: plain.id, issuer: ISSUER },
        cnf: { jkt: dispatcherJkt },
        authorization_details: plain.authority_set,
      },
      "at+jwt",
    );
    const res = await err(await handoff(token));
    expect(res.error).toBe("invalid_request");
    expect(res.mission_error).toBeUndefined();
    expect(res.mission_refusal).toBeUndefined();
    expect(res.error_description).toContain("not a dispatched instance");
  });

  it.each([
    ["suspended", "suspend", "suspended", "suspended"],
    ["revoked", "revoke", "revoked", "terminated"],
    ["completed", "complete", "completed", "terminated"],
  ] as const)(
    "an instance %s is refused invalid_request with its mission_error or mission_refusal, and no handoff grant is issued (D369)",
    async (_label, operation, missionError, lifecycleState) => {
      const instance = await dispatchInstance();
      as.kernel.transition(instance.missionId, operation);
      const res = await handoff(instance.token);
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        mission_error?: string; mission_refusal?: string;
        access_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
      expect(body.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);
      expect(body.error_description).toContain(`dispatched instance is ${lifecycleState}`);
      expect(body.access_token).toBeUndefined();
    },
  );

  it("an instance past its expires_at is refused invalid_request with mission_error expired, and no handoff grant is issued (D369)", async () => {
    const instance = await dispatchInstance();
    as.kernel.db
      .prepare("UPDATE missions SET expires_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 1000).toISOString(), instance.missionId);
    const res = await handoff(instance.token);
    const body = (await res.json()) as { error?: string; mission_error?: string; mission_refusal?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_error).toBe("expired");
    expect(body.access_token).toBeUndefined();
  });

  it("an instance whose stored lifecycle cannot be read is refused 503 temporarily_unavailable with neither Mission member, issuing and counting nothing; once readable, the same token is handed off (@spec mission-base#gating, #2095, D1378)", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const before = as.kernel.get(instance.missionId)?.derivation_count;
      corruptLifecycle(instance.missionId);
      try {
        const res = await handoff(instance.token);
        const body = (await res.json()) as Record<string, unknown>;
        expect(res.status, JSON.stringify(body)).toBe(503);
        expect(body.error).toBe("temporarily_unavailable");
        expect(res.headers.get("retry-after")).not.toBeNull();
        expect(body).not.toHaveProperty("mission_error");
        expect(body).not.toHaveProperty("mission_refusal");
        expect(body).not.toHaveProperty("access_token");
      } finally {
        restoreLifecycle(instance.missionId);
      }
      expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
      expect((await handoff(instance.token)).status).toBe(200);
    });
  });

  it.each([
    ["withdrawn", 400, "invalid_request"],
    ["stale", 503, "temporarily_unavailable"],
  ] as const)(
    "a %s dependency at the exchange's counted derivation is refused %i %s with neither Mission member, issuing no handoff grant and counting nothing (@spec runtime#input-authority-dependency, mission-base#gating, #2095, D1378)",
    async (failure, status, error) => {
      await atFixedInstant(async () => {
        const instance = await dispatchInstance();
        const before = as.kernel.get(instance.missionId)?.derivation_count;
        const gate = vi.spyOn(as.kernel, "reserveDerivation").mockImplementationOnce(() => {
          throw new GateError("authority_dependency", `injected: the dependency is ${failure}`, failure);
        });
        try {
          const res = await handoff(instance.token);
          const body = (await res.json()) as Record<string, unknown>;
          expect(gate).toHaveBeenCalled();
          expect(res.status, JSON.stringify(body)).toBe(status);
          expect(body.error).toBe(error);
          expect(res.headers.get("retry-after") !== null).toBe(status === 503);
          expect(body).not.toHaveProperty("mission_error");
          expect(body).not.toHaveProperty("mission_refusal");
          expect(body).not.toHaveProperty("access_token");
        } finally {
          gate.mockRestore();
        }
        expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
        expect(as.kernel.get(instance.missionId)?.state).toBe("active");
        expect((await handoff(instance.token)).status).toBe(200);
      });
    },
  );

  it("a subject token without readable authority is refused invalid_request (D1383 A)", async () => {
    const instance = await dispatchInstance();
    const token = await forge(
      {
        iss: ISSUER,
        aud: RESOURCE,
        client_id: "ap-agent",
        sub: "bob",
        mission: { id: instance.missionId, issuer: ISSUER },
        cnf: { jkt: dispatcherJkt },
      },
      "at+jwt",
    );
    const res = await err(await handoff(issuedAsInstance(token, instance)));
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("no readable authorization_details");
  });

  it("broader authority: a request beyond the presented token is refused invalid_authorization_details", async () => {
    const instance = await dispatchInstance();
    // A down-scoped token for the instance: the request asks for all of the
    // instance, which exceeds what this token carries.
    const narrowToken = await forge(
      {
        iss: ISSUER,
        aud: RESOURCE,
        client_id: "ap-agent",
        sub: "bob",
        mission: { id: instance.missionId, issuer: ISSUER },
        cnf: { jkt: dispatcherJkt },
        authorization_details: narrowOf(instance.authority),
      },
      "at+jwt",
    );
    issuedAsInstance(narrowToken, instance);
    const res = await err(await handoff(narrowToken, { authorization_details: JSON.stringify(instance.authority) }));
    expect(res.error).toBe("invalid_authorization_details");
    expect(res.error_description).toContain("exceed the presented token's authority");
    // Absent a request, the grant carries the presented token's authority.
    const ok = await handoff(narrowToken);
    const okb = (await ok.json()) as { access_token: string };
    expect(ok.status, JSON.stringify(okb)).toBe(200);
    expect(actionsOf(decodeJwt(okb.access_token).authorization_details)).toEqual(actionsOf(narrowOf(instance.authority)));
  });

  it("broader authority: a request beyond the current effective set is refused; absent, the grant is narrowed by it", async () => {
    const instance = await dispatchInstance();
    const all = actionsOf(instance.authority);
    expect(all.length, "the demo instance needs two actions").toBeGreaterThanOrEqual(2);
    const removed = all[all.length - 1] as string;
    contain(instance.missionId, [{ resource: RESOURCE, actions: [removed] }]);
    const res = await err(await handoff(instance.token, { authorization_details: JSON.stringify(instance.authority) }));
    expect(res.error).toBe("invalid_authorization_details");
    expect(res.error_description).toContain("exceed the Mission authority");
    const ok = await handoff(instance.token);
    const okb = (await ok.json()) as { access_token: string };
    expect(ok.status, JSON.stringify(okb)).toBe(200);
    expect(actionsOf(decodeJwt(okb.access_token).authorization_details)).not.toContain(removed);
  });

  it("a narrower request is honored", async () => {
    const instance = await dispatchInstance();
    const narrow = narrowOf(instance.authority);
    const h = await handoff(instance.token, { authorization_details: JSON.stringify(narrow) });
    const hb = (await h.json()) as { access_token: string };
    expect(h.status, JSON.stringify(hb)).toBe(200);
    expect(actionsOf(decodeJwt(hb.access_token).authorization_details)).toEqual(actionsOf(narrow));
  });

  // @spec resource-access#entry-validation (#2096, D1404): a requested
  // delegation limit is read as at creation, from the client's text.
  it("a requested max_depth that is not a safe integer written as an integer at its floor is refused invalid_authorization_details naming it, issuing no handoff grant; the instance's own max_depth written with a fraction part of zero is issued as that integer", async () => {
    const instance = await dispatchInstance(undefined, DERIVATION_POLICY.ceiling[0].delegation);
    const delegation = instance.authority[0]?.delegation as Record<string, unknown>;
    expect(Number.isSafeInteger(delegation?.max_depth), "the instance carries the template's delegation").toBe(true);
    const textWith = (text: string) => {
      const out = JSON.stringify(narrowOf(instance.authority).map((e) => ({ ...e, delegation: { ...delegation, max_depth: 7777777 } })));
      expect(out.split("7777777")).toHaveLength(2);
      return out.replace("7777777", text);
    };
    for (const text of ["-1", "1.5", "9007199254740992", "1.0000000000000001", "0.99999999999999999"]) {
      const res = await handoff(instance.token, { authorization_details: textWith(text) });
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, `${text} ${JSON.stringify(body)}`).toBe(400);
      expect(body.error, text).toBe("invalid_authorization_details");
      expect(body.error_description, text).toBe("delegation.max_depth must be a non-negative integer");
      expect(body.access_token, text).toBeUndefined();
    }
    // Text the strict reader cannot read is refused as text that does not parse.
    const nested = nestedPastStrictReader(textWith("1.0000000000000001"));
    expect(roundedIntegersByEntry(nested), "the strict reader cannot read it").toBeUndefined();
    const deep = await withRawBrackets(() => handoff(instance.token, { authorization_details: nested }));
    const deepBody = (await deep.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(deep.status, JSON.stringify(deepBody)).toBe(400);
    expect(deepBody.error).toBe("invalid_request");
    expect(deepBody.error_description).toBe("authorization_details must be a JSON array");
    expect(deepBody.access_token).toBeUndefined();
    const own = delegation.max_depth as number;
    const ok = await handoff(instance.token, { authorization_details: textWith(`${own}.0`) });
    const okb = (await ok.json()) as { access_token?: string };
    expect(ok.status, JSON.stringify(okb)).toBe(200);
    const issued = decodeJwt(okb.access_token as string).authorization_details as Array<{ delegation?: { max_depth?: unknown } }>;
    expect(issued[0]?.delegation?.max_depth).toBe(own);
  });

  // @spec resource-access#entry-validation (#1278, D457): the handed-off
  // authority is projected, which rebuilds each entry, so a requested entry
  // carrying `locations` is refused rather than issued with the member dropped.
  it("a requested entry carrying locations is refused invalid_authorization_details, issuing no handoff grant", async () => {
    const instance = await dispatchInstance();
    for (const locations of [[], [RESOURCE]]) {
      const requested = narrowOf(instance.authority).map((e) => ({ ...e, locations }));
      const res = await handoff(instance.token, { authorization_details: JSON.stringify(requested) });
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toMatch(/locations must be absent/);
      expect(body.access_token).toBeUndefined();
    }
  });

  // @spec mission#subset (#1399, D538): the handed-off authority is projected,
  // which rebuilds each entry, so a requested entry carrying an unsupported
  // member is refused rather than issued with the member dropped.
  it("a requested entry carrying an unsupported member is refused invalid_authorization_details, issuing no handoff grant", async () => {
    const instance = await dispatchInstance();
    for (const invoice_ids of [["INV-7"], []]) {
      const requested = narrowOf(instance.authority).map((e) => ({ ...e, invoice_ids }));
      const res = await handoff(instance.token, { authorization_details: JSON.stringify(requested) });
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toMatch(/invoice_ids is not a supported member/);
      expect(body.access_token).toBeUndefined();
    }
  });

  // @spec resource-access#matching-allowed-delegates (#1373): the projection
  // rebuilds each delegate matcher from `sub` and `sub_profile`, so a requested
  // matcher carrying another member is refused rather than issued without it.
  // The instance's template grants delegation, so the same request with a
  // well-formed matcher is within the presented token and the effective set:
  // the matcher check alone stands between the malformed request and a grant
  // carrying the matcher without `org`.
  it("a requested entry whose delegate matcher carries an unrecognized member is refused invalid_authorization_details, issuing no handoff grant", async () => {
    // The policy entry the template's first ceiling entry narrows grants this
    // delegation; copied verbatim, the template stays within policy.
    const instance = await dispatchInstance(undefined, DERIVATION_POLICY.ceiling[0].delegation);
    expect(instance.authority[0]?.delegation, "the instance carries the template's delegation").toBeDefined();
    const requestWith = (matcher: Readonly<Record<string, string>>, list: MatcherList) =>
      JSON.stringify(narrowOf(instance.authority).map((e) => ({ ...e, delegation: delegationWithMatcher(matcher, list) })));
    for (const [list, description] of MATCHER_LIST_CASES) {
      const res = await handoff(instance.token, { authorization_details: requestWith(MATCHER_REPRODUCTION, list) });
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toBe(description);
      expect(body.access_token).toBeUndefined();
    }
    // Positive control: with a well-formed matcher, the same request is issued a grant.
    for (const [list] of MATCHER_LIST_CASES) {
      const ok = await handoff(instance.token, { authorization_details: requestWith(WELL_FORMED_MATCHER, list) });
      const okb = (await ok.json()) as { access_token?: string };
      expect(ok.status, JSON.stringify(okb)).toBe(200);
    }
  });

  // @spec mission#subset, mission#error-mapping (#1513): each vector passes
  // both subset checks, but the projection drops its entry; the request is
  // refused rather than issued without it. The second action keeps the
  // trimmed entry from being covered by the first.
  it("a requested set the projection cannot issue whole is refused invalid_authorization_details, issuing no handoff grant; the whole set is issued", async () => {
    const instance = await dispatchInstance();
    const first = instance.authority[0] as AuthorityEntry;
    expect(first.actions.length, "the demo instance's first entry needs two actions").toBeGreaterThanOrEqual(2);
    expect(first.constraints?.vendors, "the demo instance's first entry needs a vendors constraint").toBeDefined();
    const entryWith = (action: string) => ({ ...first, actions: [action] });
    const kept = entryWith(first.actions[0] as string);
    const second = entryWith(first.actions[1] as string);
    const cases = [
      { ...second, capability_sources: [{ action: first.actions[1] as string }] },
      { ...second, constraints: { ...first.constraints, vendors: [] } },
    ];
    for (const poisoned of cases) {
      const res = await handoff(instance.token, { authorization_details: JSON.stringify([kept, poisoned]) });
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, JSON.stringify({ poisoned, body })).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toBe("requested authorization_details cannot be issued whole");
      expect(body.access_token).toBeUndefined();
    }
    const ok = await handoff(instance.token, { authorization_details: JSON.stringify([kept, second]) });
    const okb = (await ok.json()) as { access_token: string };
    expect(ok.status, JSON.stringify(okb)).toBe(200);
    expect(actionsOf(decodeJwt(okb.access_token).authorization_details).sort()).toEqual(
      [...first.actions.slice(0, 2)].sort(),
    );
  });

  // @spec mission#subset (#1513 review): the same beside an overlapping entry
  // for the same action, which covers the dropped one once bindings are set
  // aside; the binding the instance records is issued.
  it("an entry the projection drops is refused beside an overlapping entry that is issued; the recorded binding is issued", async () => {
    const instance = await dispatchInstance();
    const first = instance.authority[0] as AuthorityEntry;
    const action = first.actions[0] as string;
    const recorded = first.capability_sources?.find((b) => b.action === action);
    expect(recorded, "the demo instance records a binding for its first action").toBeDefined();
    const binding = recorded as NonNullable<typeof recorded>;
    const kept = { ...first, actions: [action] };
    const cases = [
      // The recorded binding with another definition's digest.
      { ...kept, capability_sources: [{ ...binding, source_digest: `sha-256:${"A".repeat(43)}` }] },
      // An empty vendor list, which the kept entry's vendors cover.
      { ...kept, constraints: { ...first.constraints, vendors: [] } },
    ];
    for (const poisoned of cases) {
      for (const details of [[poisoned], [kept, poisoned]]) {
        const res = await handoff(instance.token, { authorization_details: JSON.stringify(details) });
        const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
        expect(res.status, JSON.stringify({ details, body })).toBe(400);
        expect(body.error).toBe("invalid_authorization_details");
        expect(body.error_description).toBe("requested authorization_details cannot be issued whole");
        expect(body.access_token).toBeUndefined();
      }
    }
    const ok = await handoff(instance.token, {
      authorization_details: JSON.stringify([{ ...kept, capability_sources: [binding] }]),
    });
    const okb = (await ok.json()) as { access_token: string };
    expect(ok.status, JSON.stringify(okb)).toBe(200);
    const issued = decodeJwt(okb.access_token).authorization_details as AuthorityEntry[];
    expect(issued.map((e) => e.capability_sources)).toEqual([[binding]]);
  });
});

/** A real handoff grant for `instance`, from the exchange. */
async function grantFor(instance: Instance, extra: Record<string, string> = {}): Promise<string> {
  const h = await handoff(instance.token, extra);
  const hb = (await h.json()) as { access_token: string };
  expect(h.status, JSON.stringify(hb)).toBe(200);
  return hb.access_token;
}

describe("Dispatch Handoff: redemption refusals (@spec mission-template#dispatch-handoff redemption)", () => {

  it("wrong recipient: a client the grant does not name is refused, and the grant stays redeemable by the Agent", async () => {
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    const res = await err(await redeem(grant, "intruder", otherDpop));
    expect(res.error).toBe("invalid_grant");
    expect(res.error_description).toContain("redeemer does not match the authenticated client");
    const ok = await redeem(grant);
    expect(ok.status).toBe(200);
  });

  it("the Dispatcher cannot redeem: it is not registered for the jwt-bearer grant", async () => {
    const instance = await dispatchInstance();
    const res = await err(await redeem(await grantFor(instance), "dispatcher", dispatcherDpop));
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("not allowed for this client");
  });

  it("single use: a second redemption is refused invalid_grant and counts nothing", async () => {
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    expect((await redeem(grant)).status).toBe(200);
    const counted = as.kernel.get(instance.missionId)?.derivation_count;
    const again = await err(await redeem(grant));
    expect(again.error).toBe("invalid_grant");
    expect(again.error_description).toContain("already redeemed");
    // Even under a fresh key of the Agent's.
    const third = await err(await redeem(grant, "agent", otherDpop));
    expect(third.error_description).toContain("already redeemed");
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(counted);
  });

  it("single use under concurrency: of two simultaneous redemptions exactly one succeeds, counted once", async () => {
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    const before = as.kernel.get(instance.missionId)?.derivation_count ?? 0;
    const results = await Promise.all([redeem(grant), redeem(grant, "agent", otherDpop)]);
    const statuses = results.map((r) => r.status).sort();
    expect(statuses).toEqual([200, 400]);
    // The loser met the winner's reservation (retryable) or its consumption,
    // refused invalid_grant either way (RFC 7523 Section 3.1, D1415).
    const loser = (await (results.find((r) => r.status === 400) as Response).json()) as { error?: string; error_description?: string };
    expect(loser.error).toBe("invalid_grant");
    expect(loser.error_description).toMatch(/is in progress; the grant redeems only if that redemption issues nothing|already redeemed/);
    // Once the winner has its token, a retry is a replay.
    const after = await err(await redeem(grant));
    expect(after.error).toBe("invalid_grant");
    expect(after.error_description).toContain("already redeemed");
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
  });

  it("wrong audience: a grant whose aud is not this token endpoint is refused", async () => {
    const instance = await dispatchInstance();
    const grant = await forgeGrant(instance.missionId, AGENT_ID, instance.authority, { aud: RESOURCE });
    const res = await err(await redeem(grant));
    expect(res.error).toBe("invalid_grant");
    expect(res.error_description).toBe("invalid dispatch handoff grant");
    // The same grant with the right aud redeems: aud alone was the refusal.
    expect((await redeem(await forgeGrant(instance.missionId, AGENT_ID, instance.authority))).status).toBe(200);
  });

  it("an expired grant, or one from another issuer, is refused", async () => {
    const instance = await dispatchInstance();
    const expired = await forgeGrant(instance.missionId, AGENT_ID, instance.authority, {
      exp: Math.floor(Date.now() / 1000) - 10,
    });
    expect((await err(await redeem(expired))).error_description).toBe("invalid dispatch handoff grant");
    const foreign = await forgeGrant(instance.missionId, AGENT_ID, instance.authority, { iss: "https://other.example" });
    expect((await err(await redeem(foreign))).error_description).toBe("invalid dispatch handoff grant");
  });

  it("defence in depth: a grant naming a client that is not the instance's Agent, or a non-instance Mission, is refused", async () => {
    const instance = await dispatchInstance();
    const misnamed = await forgeGrant(instance.missionId, INTRUDER_ID, instance.authority);
    const res = await err(await redeem(misnamed, "intruder", otherDpop));
    expect(res.error).toBe("invalid_grant");
    expect(res.error_description).toContain("does not match a dispatched instance's selected Agent");

    const plain = as.kernel.approve({
      intent: { goal: "plain", target_resources: [RESOURCE], expires_at: FAR_FUTURE } as never,
      subject: { iss: ISSUER, sub: "alice" },
      approver: { iss: ISSUER, sub: "bob" },
      clientId: AGENT_ID,
      approvalEventId: `handoff-plain-${seq++}`,
    });
    const noLineage = await forgeGrant(plain.id, AGENT_ID, plain.authority_set);
    expect((await err(await redeem(noLineage))).error_description).toContain(
      "does not match a dispatched instance's selected Agent",
    );
  });

  it("a suspended instance refuses redemption without consuming the grant; after resume it redeems", async () => {
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    as.kernel.transition(instance.missionId, "suspend");
    const res = await err(await redeem(grant));
    expect(res.error).toBe("mission_refused");
    expect(res.mission_refusal).toBe("suspended");
    as.kernel.transition(instance.missionId, "resume");
    expect((await redeem(grant)).status).toBe(200);
  });

  it("an instance whose stored lifecycle cannot be read refuses redemption 503 temporarily_unavailable with neither Mission member, counting nothing; the grant stays redeemable (@spec mission-base#gating, #2095, D1378)", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const grant = await grantFor(instance);
      const before = as.kernel.get(instance.missionId)?.derivation_count;
      corruptLifecycle(instance.missionId);
      try {
        const res = await redeem(grant);
        const body = (await res.json()) as Record<string, unknown>;
        expect(res.status, JSON.stringify(body)).toBe(503);
        expect(body.error).toBe("temporarily_unavailable");
        expect(res.headers.get("retry-after")).not.toBeNull();
        expect(body).not.toHaveProperty("mission_error");
        expect(body).not.toHaveProperty("mission_refusal");
        expect(body).not.toHaveProperty("access_token");
      } finally {
        restoreLifecycle(instance.missionId);
      }
      expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
      expect((await redeem(grant)).status).toBe(200);
    });
  });

  it.each([
    ["invalidated", 400, "invalid_grant"],
    ["unavailable", 503, "temporarily_unavailable"],
  ] as const)(
    "a redemption whose dependency is %s at its counted derivation is refused %i %s with neither Mission member, counting nothing; the grant stays redeemable (@spec runtime#input-authority-dependency, mission-base#gating, #2095, D1378)",
    async (failure, status, error) => {
      await atFixedInstant(async () => {
        const instance = await dispatchInstance();
        const grant = await grantFor(instance);
        const before = as.kernel.get(instance.missionId)?.derivation_count;
        const gate = vi.spyOn(as.kernel, "reserveDerivation").mockImplementationOnce(() => {
          throw new GateError("authority_dependency", `injected: the dependency is ${failure}`, failure);
        });
        try {
          const res = await redeem(grant);
          const body = (await res.json()) as Record<string, unknown>;
          expect(gate).toHaveBeenCalled();
          expect(res.status, JSON.stringify(body)).toBe(status);
          expect(body.error).toBe(error);
          expect(res.headers.get("retry-after") !== null).toBe(status === 503);
          expect(body).not.toHaveProperty("mission_error");
          expect(body).not.toHaveProperty("mission_refusal");
          expect(body).not.toHaveProperty("access_token");
        } finally {
          gate.mockRestore();
        }
        expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
        expect(as.kernel.get(instance.missionId)?.state).toBe("active");
        expect((await redeem(grant)).status).toBe(200);
      });
    },
  );

  it("the redeemed authority is narrowed by the effective set at redemption; fully contained, it is refused", async () => {
    const instance = await dispatchInstance();
    const all = actionsOf(instance.authority);
    const removed = all[all.length - 1] as string;
    const partial = await grantFor(instance);
    contain(instance.missionId, [{ resource: RESOURCE, actions: [removed] }]);
    const r = await redeem(partial);
    const rb = (await r.json()) as { authorization_details?: unknown };
    expect(r.status, JSON.stringify(rb)).toBe(200);
    expect(actionsOf(rb.authorization_details)).not.toContain(removed);
    expect(actionsOf(decodeJwt((rb as { access_token: string }).access_token).authorization_details)).not.toContain(removed);

    // The grant's own actions contained, the instance's others live: refused.
    const other = await dispatchInstance();
    const narrow = narrowOf(other.authority);
    const grant = await grantFor(other, { authorization_details: JSON.stringify(narrow) });
    contain(other.missionId, [{ resource: RESOURCE, actions: actionsOf(narrow) }]);
    const refused = await err(await redeem(grant));
    expect(refused.error).toBe("invalid_grant");
    expect(refused.error_description).toContain("no longer within the instance's effective authority");

    // The whole instance contained: the kernel's gate refuses first.
    const third = await dispatchInstance();
    const whole = await grantFor(third);
    contain(third.missionId, [{ resource: RESOURCE }]);
    expect((await err(await redeem(whole))).error).toBe("invalid_grant");
  });

  it("a redemption without a DPoP proof is refused invalid_dpop_proof with neither Mission member, taking nothing, and the same grant then redeems (D1419 (5))", async () => {
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    const res = await fetch(TOKEN_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: CHILD_JWT_BEARER_GRANT_TYPE,
        assertion: grant,
        client_assertion: await clientAssertion("agent"),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toEqual({ error: "invalid_dpop_proof", error_description: "DPoP proof JWT required" });
    const redeemed = await redeem(grant);
    expect(redeemed.status, await redeemed.clone().text()).toBe(200);
  });
});

describe("Dispatch Handoff: complete, fresh DPoP proofs on both legs (@spec RFC 9449 Section 4.3, #1163 review)", () => {
  /** The refused proofs: no iat, a day old, past the 240 s past bound, and an hour ahead. */
  const stale = () => [
    { label: "no iat", claims: {}, description: "DPoP proof has no iat" },
    { label: "a day old", claims: { iat: nowS() - 86_400 }, description: "outside the acceptance window" },
    { label: "past the window", claims: { iat: nowS() - 260 }, description: "outside the acceptance window" },
    { label: "an hour ahead", claims: { iat: nowS() + 3_600 }, description: "outside the acceptance window" },
  ];

  it("the exchange refuses an incomplete, stale or future-dated proof; a proof within the window succeeds", async () => {
    const instance = await dispatchInstance();
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: instance.token,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
    };
    for (const { label, claims, description } of stale()) {
      const res = await err(
        await tokenRequest("dispatcher", dispatcherDpop, params, (extra) => rawProof(dispatcherDpop, { ...claims, ...extra })),
      );
      expect(res.status, label).toBe(400);
      expect(res.error, label).toBe("invalid_dpop_proof");
      expect(res.error_description, label).toContain(description);
    }
    const ok = await tokenRequest("dispatcher", dispatcherDpop, params, (extra) =>
      rawProof(dispatcherDpop, { iat: nowS() - 200, ...extra }),
    );
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
  });

  it("the Agent's narrowing exchange refuses an incomplete, stale or future-dated proof, counting nothing; within the window it succeeds (#1157 review P1)", async () => {
    const instance = await dispatchInstance();
    const agentToken = await handedOff(instance);
    const params = narrowParams(agentToken);
    const before = as.kernel.get(instance.missionId)?.derivation_count;
    for (const { label, claims, description } of stale()) {
      const res = await err(await tokenRequest("agent", agentDpop, params, (extra) => rawProof(agentDpop, { ...claims, ...extra })));
      expect(res.status, label).toBe(400);
      expect(res.error, label).toBe("invalid_dpop_proof");
      expect(res.error_description, label).toContain(description);
    }
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    const ok = await tokenRequest("agent", agentDpop, params, (extra) => rawProof(agentDpop, { iat: nowS() - 200, ...extra }));
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
  });

  it("the redemption refuses an incomplete, stale or future-dated proof, or a private or symmetric proof key, taking nothing; the grant then redeems", async () => {
    const instance = await dispatchInstance();
    const h = await handoff(instance.token);
    const grant = ((await h.json()) as { access_token: string }).access_token;
    const before = as.kernel.get(instance.missionId)?.derivation_count;
    const params = { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant };
    for (const { label, claims, description } of stale()) {
      const res = await err(
        await tokenRequest("agent", agentDpop, params, (extra) => rawProof(agentDpop, { ...claims, ...extra })),
      );
      expect(res.status, label).toBe(400);
      expect(res.error, label).toBe("invalid_dpop_proof");
      expect(res.error_description, label).toContain(description);
    }
    const privateJwk = (await exportJWK(agentDpop.privateKey)) as JWK;
    const leaked = await err(
      await tokenRequest("agent", agentDpop, params, (extra) =>
        rawProof(agentDpop, { iat: nowS(), ...extra }, privateJwk),
      ),
    );
    expect(leaked.error).toBe("invalid_dpop_proof");
    expect(leaked.error_description).toBe("invalid DPoP proof");
    // A symmetric proof key: an HS256 proof under the `oct` key in its own header.
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const octJwk = { kty: "oct", k: Buffer.from(secret).toString("base64url") };
    const symmetric = await err(
      await tokenRequest("agent", agentDpop, params, (extra) =>
        new SignJWT({ htu: TOKEN_ENDPOINT, htm: "POST", jti: crypto.randomUUID(), iat: nowS(), ...extra })
          .setProtectedHeader({ alg: "HS256", typ: "dpop+jwt", jwk: octJwk })
          .sign(secret),
      ),
    );
    expect(symmetric.error).toBe("invalid_dpop_proof");
    expect(symmetric.error_description).toBe("invalid DPoP proof");
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    expect((await redeem(grant)).status).toBe(200);
  });
});

describe("Dispatch Handoff: a redemption that issues no token leaves the grant redeemable (#1163 review)", () => {
  async function grantOf(instance: Instance): Promise<string> {
    const h = await handoff(instance.token);
    const hb = (await h.json()) as { access_token: string };
    expect(h.status, JSON.stringify(hb)).toBe(200);
    return hb.access_token;
  }

  it("an authority-source outage before the grant is taken refuses 503; restored, the same grant redeems", async () => {
    const instance = await dispatchInstance();
    const grant = await grantOf(instance);
    const before = as.kernel.get(instance.missionId)?.derivation_count ?? 0;
    sourceOutage = "authority source unavailable";
    let res: Awaited<ReturnType<typeof err>>;
    try {
      res = await err(await redeem(grant));
    } finally {
      sourceOutage = undefined;
    }
    expect(res.status).toBe(503);
    expect(res.error).toBe("temporarily_unavailable");
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    const ok = await redeem(grant);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
  });

  /** The consumed-grant row for `grant`'s jti, if any. */
  const takenRow = (grant: string) =>
    as.kernel.dispatchHandoffs.db
      .prepare("SELECT state FROM dispatch_handoff_consumed WHERE jti = ?")
      .get(decodeJwt(grant).jti as string) as { state: string } | undefined;

  it("a derivation refused after the grant is taken releases it; once derivable again, the same grant redeems", async () => {
    const instance = await dispatchInstance();
    const grant = await grantOf(instance);
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = derivation_count WHERE id = ?").run(instance.missionId);
    const refused = await err(await redeem(grant));
    expect(refused.error).toBe("mission_refused");
    expect(refused.mission_refusal).toBe("derivations_exhausted");
    expect(takenRow(grant), "the reservation was released").toBeUndefined();
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = NULL WHERE id = ?").run(instance.missionId);
    expect((await redeem(grant)).status).toBe(200);
    expect(takenRow(grant)?.state).toBe("consumed");
  });

  it("an issuance failure after the derivation is reserved releases the grant; the retry redeems and counts it once", async () => {
    const instance = await dispatchInstance();
    const grant = await grantOf(instance);
    const before = as.kernel.get(instance.missionId)?.derivation_count ?? 0;
    // The token save re-gates the instance; fail the first such gate after
    // the derivation was reserved (the count has moved), once.
    const real = as.kernel.gateActive.bind(as.kernel);
    let injected = false;
    const spy = vi.spyOn(as.kernel, "gateActive").mockImplementation((id: string) => {
      if (!injected && (as.kernel.get(id)?.derivation_count ?? 0) > before) {
        injected = true;
        throw new GateError("mission_not_active", "injected issuance failure");
      }
      return real(id);
    });
    let refused: Awaited<ReturnType<typeof err>>;
    try {
      refused = await err(await redeem(grant));
    } finally {
      spy.mockRestore();
    }
    expect(injected, "the issuance-time gate ran after the derivation was reserved").toBe(true);
    expect(refused.status).toBe(400);
    expect(refused.error).toBe("mission_refused");
    expect(takenRow(grant), "the reservation was released").toBeUndefined();
    // The failed attempt reserved its derivation; the retry replays it.
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
    const ok = await redeem(grant);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
    expect((await err(await redeem(grant))).error_description).toContain("already redeemed");
  });
});

describe("Dispatch Handoff behind the templates capability (adapters/capabilities.ts)", () => {
  const without = (...off: ProviderCapability[]) => new Set(ALL_PROVIDER_CAPABILITIES.filter((c) => !off.includes(c)));
  /** POST /token on another deployment, as `party` (its own client keys), with a DPoP proof under `keys`. */
  async function tokenAt(
    built: BuiltAs,
    issuer: string,
    party: "dispatcher" | "agent",
    keys: Keys,
    params: Record<string, string>,
  ): Promise<Response> {
    const jwk = party === "dispatcher" ? built.agentClientJwk : built.childClientJwk;
    const clientKey = (await importJWK(jwk as never, "ES256")) as CryptoKey;
    const assertion = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: clientKids[party] })
      .setIssuer(clientIds[party])
      .setSubject(clientIds[party])
      .setAudience(issuer)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(clientKey);
    const send = async (extra: Record<string, unknown> = {}): Promise<Response> => {
      const proof = await new SignJWT({ htu: `${issuer}/token`, htm: "POST", ...extra })
        .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
        .setIssuedAt()
        .setJti(crypto.randomUUID())
        .sign(keys.privateKey);
      return fetch(`${issuer}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", dpop: proof },
        body: new URLSearchParams({
          ...params,
          client_assertion: assertion,
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
    };
    let res = await send();
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send({ nonce });
    return res;
  }

  it("templates off: the handoff exchange is refused before any token is read, and a handoff grant is not redeemed", async () => {
    const issuer = `http://localhost:${PORT + 1}`;
    const built = await buildAuthorizationServer({ issuer, allowHeadlessAdjudication: true, capabilities: without("templates") });
    const listening = built.provider.listen(PORT + 1);
    try {
      const exchange = await err(
        await tokenAt(built, issuer, "dispatcher", dispatcherDpop, {
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: "not-a-token",
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
        }),
      );
      expect(exchange.error).toBe("invalid_request");
      expect(exchange.error_description).toContain("(templates) is not enabled");
      // A handoff-typ assertion meets the capability gate, not the handoff
      // handler (whose own refusal names the grant).
      const keys = await generateKeyPair("ES256");
      const grant = await new SignJWT({ client_id: AGENT_ID })
        .setProtectedHeader({ alg: "ES256", typ: DISPATCH_HANDOFF_TYP })
        .sign(keys.privateKey);
      const redeemed = await err(
        await tokenAt(built, issuer, "agent", agentDpop, { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant }),
      );
      expect(redeemed.error).toBe("invalid_grant");
      expect(redeemed.error_description).not.toBe("invalid dispatch handoff grant");
    } finally {
      listening.close();
    }
  });

  it("child delegation off, templates on: jwt-bearer redeems handoff grants only, never a child grant", async () => {
    const issuer = `http://localhost:${PORT + 2}`;
    const { alg, kid } = TOPOLOGY.keys.asToken;
    const keys = await generateKeyPair(alg, { extractable: true });
    const built = await buildAuthorizationServer({
      issuer,
      allowHeadlessAdjudication: true,
      capabilities: without("child-delegation"),
      testTokenSigningJwk: (await exportJWK(keys.privateKey)) as JWK,
    });
    const listening = built.provider.listen(PORT + 2);
    try {
      // A validly signed child grant for a Mission the Agent is the client of.
      const plain = built.kernel.approve({
        intent: { goal: "plain", target_resources: [RESOURCE], expires_at: FAR_FUTURE } as never,
        subject: { iss: issuer, sub: "alice" },
        approver: { iss: issuer, sub: "bob" },
        clientId: AGENT_ID,
        approvalEventId: `handoff-cap-${seq++}`,
      });
      const childGrant = await new SignJWT({ client_id: AGENT_ID, mission: { id: plain.id, issuer } })
        .setProtectedHeader({ alg, kid, typ: CHILD_GRANT_TYP })
        .setIssuer(issuer)
        .setAudience(`${issuer}/token`)
        .setIssuedAt()
        .setExpirationTime("2m")
        .setJti(crypto.randomUUID())
        .sign(keys.privateKey);
      const res = await err(
        await tokenAt(built, issuer, "agent", agentDpop, { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: childGrant }),
      );
      expect(res.status, JSON.stringify(res)).toBe(400);
      expect(res.error).toBe("invalid_grant");
    } finally {
      listening.close();
    }
  });
});

describe("the handoff grant's own validation (unit)", () => {
  async function signer() {
    const keys = await generateKeyPair("ES256", { extractable: true });
    const jwks = { keys: [{ ...(await exportJWK(keys.publicKey)), kid: "k1", alg: "ES256" }] };
    const sign = (claims: Record<string, unknown>, typ = DISPATCH_HANDOFF_TYP, expIn = 60) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "ES256", kid: "k1", typ })
        .setIssuedAt()
        .setExpirationTime(Math.floor(Date.now() / 1000) + expIn)
        .setJti(crypto.randomUUID())
        .sign(keys.privateKey);
    return { jwks, sign };
  }
  const base = {
    iss: ISSUER,
    aud: TOKEN_ENDPOINT,
    client_id: AGENT_ID,
    mission: { id: "mis_1", issuer: ISSUER },
    authorization_details: [{ type: "mission_resource_access", resource: RESOURCE, actions: ["a"] }],
  };

  it("accepts a well-formed grant and reads its members", async () => {
    const { jwks, sign } = await signer();
    const v = await verifyDispatchHandoffGrant(await sign(base), jwks as never, ISSUER);
    expect(v?.clientId).toBe(AGENT_ID);
    expect(v?.missionId).toBe("mis_1");
    expect(v?.missionIssuer).toBe(ISSUER);
    expect(v?.authority).toEqual(base.authorization_details);
  });

  it("refuses a foreign signature, the wrong typ (a child grant included), aud, iss, an expired grant, and missing members", async () => {
    const { jwks, sign } = await signer();
    const check = async (jws: string) => verifyDispatchHandoffGrant(jws, jwks as never, ISSUER);
    const foreign = await signer();
    expect(await check(await foreign.sign(base))).toBeUndefined();
    expect(await check(await sign(base, "mission-child-grant+jwt"))).toBeUndefined();
    expect(await check(await sign(base, "JWT"))).toBeUndefined();
    expect(await check(await sign({ ...base, aud: RESOURCE }))).toBeUndefined();
    expect(await check(await sign({ ...base, aud: ISSUER }))).toBeUndefined();
    expect(await check(await sign({ ...base, iss: "https://other.example" }))).toBeUndefined();
    expect(await check(await sign(base, DISPATCH_HANDOFF_TYP, -10))).toBeUndefined();
    expect(await check(await sign({ ...base, client_id: undefined }))).toBeUndefined();
    expect(await check(await sign({ ...base, mission: { issuer: ISSUER } }))).toBeUndefined();
    expect(await check(await sign({ ...base, authorization_details: [] }))).toBeUndefined();
    expect(await check(await sign({ ...base, authorization_details: undefined }))).toBeUndefined();
  });
});

describe("the consumed-grant store (unit, @spec mission-template#dispatch-handoff single use)", () => {
  it("reserves atomically, releases only an unconfirmed reservation, and remembers a consumed jti through exp plus skew", () => {
    let now = Date.parse("2026-10-08T00:00:00Z");
    const store = new DispatchHandoffStore(() => new Date(now));
    const expMs = now + 300_000;
    const j1 = { jti: "j1", missionId: "m", expMs };
    expect(store.reserve(j1)).toBe("reserved");
    expect(store.reserve(j1)).toBe("in-progress");
    // A reservation that issued nothing is released: the grant is redeemable again.
    store.release("j1");
    expect(store.reserve(j1)).toBe("reserved");
    store.confirm("j1");
    expect(store.reserve(j1)).toBe("consumed");
    // A consumed grant is never released.
    store.release("j1");
    expect(store.reserve(j1)).toBe("consumed");
    // Past exp, within the skew allowance: still remembered.
    now = expMs + DISPATCH_HANDOFF_SKEW_MS - 1;
    expect(store.reserve(j1)).toBe("consumed");
    // Another jti meanwhile is independent.
    expect(store.reserve({ jti: "j2", missionId: "m", expMs: now + 1000 })).toBe("reserved");
    // Past the horizon: pruned (the grant itself no longer verifies by then).
    now = expMs + DISPATCH_HANDOFF_SKEW_MS + 1;
    store.reserve({ jti: "j3", missionId: "m", expMs: now + 1000 });
    const rows = store.db.prepare("SELECT jti FROM dispatch_handoff_consumed ORDER BY jti").all() as Array<{ jti: string }>;
    expect(rows.map((r) => r.jti)).toEqual(["j2", "j3"]);
  });
});

describe("the Dispatch Handoff at the DPoP replay cache's bound (@spec RFC 9449 Section 11.1, #1173, D375)", () => {
  it("both legs refuse a new proof temporarily_unavailable with Retry-After, a seen proof stays a replay, and the grant redeems once capacity frees", async () => {
    const handoffParams = (token: string) => ({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: token,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
    });
    // While the cache is open: a grant for the redemption leg, and a proof it has seen.
    const h = await handoff((await dispatchInstance()).token);
    expect(h.status).toBe(200);
    const grant = ((await h.json()) as { access_token: string }).access_token;
    let accepted = "";
    const seen = await tokenRequest("dispatcher", dispatcherDpop, handoffParams((await dispatchInstance()).token), async (extra) => {
      accepted = await rawProof(dispatcherDpop, { iat: nowS(), ...extra });
      return accepted;
    });
    expect(seen.status).toBe(200);
    const fresh = await dispatchInstance();
    replay.full = true;
    try {
      for (const [label, res] of [
        ["the exchange", await handoff(fresh.token)],
        ["the redemption", await redeem(grant)],
      ] as const) {
        const body = (await res.json()) as { error?: string; access_token?: string };
        expect(res.status, `${label}: ${JSON.stringify(body)}`).toBe(503);
        expect(body.error, label).toBe("temporarily_unavailable");
        expect(res.headers.get("retry-after"), label).toBe(String(SWITCHED_RETRY_AFTER_S));
        expect(body.access_token, label).toBeUndefined();
      }
      const replayed = await tokenRequest("dispatcher", dispatcherDpop, handoffParams(fresh.token), async () => accepted);
      const replayedBody = (await replayed.json()) as { error?: string; error_description?: string };
      expect(replayed.status, "a seen proof").toBe(400);
      expect(replayedBody.error, "a seen proof").toBe("invalid_dpop_proof");
      expect(replayedBody.error_description, "a seen proof").toContain("replayed");
    } finally {
      replay.full = false;
    }
    // The refused redemption took nothing: the grant redeems once capacity frees.
    expect((await redeem(grant)).status).toBe(200);
  });
});

describe("the Dispatch Handoff exchange's unconstrained subject_token (@spec mission-template#dispatch-handoff, #1210)", () => {
  it("refuses a subject_token that is not sender-constrained with invalid_request, the code for steps 1 and 2 (D1383 A)", async () => {
    const instance = await dispatchInstance();
    const res = await err(await handoff(await resignWithCnf(instance.token, tokenKey, undefined)));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("not sender-constrained");
  });
});

describe("the Dispatch Handoff refuses an invalid or unacceptable subject_token as a Token Exchange does (@spec mission-template#handoff-request, #1178, #2095 D1383 A)", () => {
  // A failure of steps 1 or 2 is an unacceptable input at a Token Exchange:
  // invalid_request, with neither Mission member.
  it.each(INVALID_SUBJECT_TOKENS)("refuses %s with invalid_request and issues no handoff grant", async (_name, make, description) => {
    const instance = await dispatchInstance();
    const res = await handoff(await make(instance.token, tokenKey));
    const body = (await res.json()) as Record<string, unknown>;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain(description);
    expect(body.access_token).toBeUndefined();
    expect(body.mission_error).toBeUndefined();
    expect(body.mission_refusal).toBeUndefined();
  });
});

describe("a dispatched instance's token is sender-constrained at introspection too (@spec mission-template#grant-type, mission#introspection, #825 D402)", () => {
  /** RFC 7662 introspection as the payments resource's registered principal. */
  const introspect = async (token: string): Promise<Record<string, unknown>> => {
    const res = await fetch(`${ISSUER}/introspect`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${Buffer.from("rs-payments:dev-introspection-rs-payments").toString("base64")}`,
      },
      body: new URLSearchParams({ token }).toString(),
    });
    return (await res.json()) as Record<string, unknown>;
  };

  it("returns only active false to a resource server introspecting an unspent handoff grant", async () => {
    const instance = await dispatchInstance();
    const response = await handoff(instance.token);
    const grant = (await response.json() as { access_token: string }).access_token;
    expect(response.status).toBe(200);
    expect(await introspect(grant)).toEqual({ active: false });
    expect((await redeem(grant)).status).toBe(200);
  });

  it("answers a dispatched token re-signed without cnf with a bare active:false, while the token as issued introspects active as DPoP", async () => {
    const instance = await dispatchInstance();
    expect(await introspect(instance.token)).toMatchObject({ active: true, token_type: "DPoP", cnf: { jkt: dispatcherJkt } });
    expect(await introspect(await resignWithCnf(instance.token, tokenKey, undefined))).toEqual({ active: false });
  });
});

describe("self-dispatch: a Dispatcher that is its instance's selected Agent skips the handoff (@spec mission-template#dispatch-handoff, continuation#transport-async, #1195, D387, D390)", () => {
  /** A template whose one Dispatcher (ap-agent) is also its one Agent, and one dispatched instance. */
  const selfDispatchInstance = (): Promise<Instance> => dispatchInstance([clientIds.dispatcher]);
  const countOf = (missionId: string): number | undefined => as.kernel.get(missionId)?.derivation_count;

  it("narrows the instance token itself under its own key, counted once, and refreshes the instance's grant lineage with the Dispatch response's refresh token", async () => {
    const instance = await selfDispatchInstance();
    const record = as.kernel.get(instance.missionId);
    // The Dispatcher is the selected Agent: the instance's recorded client_id
    // is the client the Dispatch returned the token to, bound to its key.
    expect(record?.client_id).toBe(clientIds.dispatcher);
    expect(record?.template).toBeDefined();
    const dispatched = decodeJwt(instance.token);
    expect(dispatched.client_id).toBe(clientIds.dispatcher);
    expect(dispatched.aud).toBe(RESOURCE);
    expect((dispatched.cnf as { jkt?: string }).jkt).toBe(dispatcherJkt);
    const before = countOf(instance.missionId) as number;

    const n = await narrowRequest(instance.token, "dispatcher", dispatcherDpop);
    const nb = (await n.json()) as { access_token: string; issued_token_type?: string; refresh_token?: string; authorization_details?: unknown };
    expect(n.status, JSON.stringify(nb)).toBe(200);
    expect(nb.issued_token_type).toBe(ACCESS_TOKEN_TOKEN_TYPE);
    expect(nb.refresh_token).toBeUndefined();
    const narrowed = decodeJwt(nb.access_token);
    // A resource-audienced token for the instance, under the instance token's key.
    expect(narrowed.aud).toBe(RESOURCE);
    expect(narrowed.client_id).toBe(clientIds.dispatcher);
    expect((narrowed.cnf as { jkt?: string }).jkt).toBe(dispatcherJkt);
    expect((narrowed.mission as { id?: string }).id).toBe(instance.missionId);
    expect(nb.authorization_details).toEqual(instance.authority);
    // D390: skipping the handoff skips no count; the narrowing exchange is one derivation.
    expect(countOf(instance.missionId)).toBe(before + 1);

    // A narrower request is issued exactly that subset, again under the instance token's key, counted once more.
    const strict = await tokenRequest("dispatcher", dispatcherDpop, {
      ...narrowParams(instance.token),
      authorization_details: JSON.stringify(narrowOf(instance.authority)),
    });
    const sb = (await strict.json()) as { access_token?: string; refresh_token?: string; authorization_details?: unknown };
    expect(strict.status, JSON.stringify(sb)).toBe(200);
    expect(sb.refresh_token).toBeUndefined();
    expect(actionsOf(instance.authority).length).toBeGreaterThan(actionsOf(narrowOf(instance.authority)).length);
    expect(actionsOf(decodeJwt(sb.access_token as string).authorization_details)).toEqual(actionsOf(narrowOf(instance.authority)));
    expect(actionsOf(sb.authorization_details)).toEqual(actionsOf(narrowOf(instance.authority)));
    expect((decodeJwt(sb.access_token as string).cnf as { jkt?: string }).jkt).toBe(dispatcherJkt);
    expect(countOf(instance.missionId)).toBe(before + 2);

    // @spec mission-template#dispatcher-as-agent (#2095, D1379): the Dispatch
    // response started the instance's grant lineage; its refresh token
    // refreshes the instance under the Dispatcher's key, counted once more.
    expect(typeof instance.refreshToken).toBe("string");
    const refreshed = await refresh(instance.refreshToken as string, {}, "dispatcher", dispatcherDpop);
    const fb = (await refreshed.json()) as { access_token?: string; authorization_details?: unknown };
    expect(refreshed.status, JSON.stringify(fb)).toBe(200);
    const refreshedToken = decodeJwt(fb.access_token as string);
    expect(refreshedToken.aud).toBe(RESOURCE);
    expect(refreshedToken.client_id).toBe(clientIds.dispatcher);
    expect((refreshedToken.cnf as { jkt?: string }).jkt).toBe(dispatcherJkt);
    expect((refreshedToken.mission as { id?: string }).id).toBe(instance.missionId);
    expect(fb.authorization_details).toEqual(instance.authority);
    expect(countOf(instance.missionId)).toBe(before + 3);
  });

  it("wrong client: another client presenting the self-dispatched instance's token, even with its key, is refused and counts nothing", async () => {
    const instance = await selfDispatchInstance();
    const before = countOf(instance.missionId);
    const res = await narrowRequest(instance.token, "intruder", dispatcherDpop);
    const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not issued to the requesting client");
    expect(body.access_token).toBeUndefined();
    expect(countOf(instance.missionId)).toBe(before);
  });

  it("wrong client: a selected Agent that is not the Dispatcher cannot skip the handoff by presenting the Dispatcher's instance token, even with its key", async () => {
    // An ordinary instance: the Agent is the approved agent (self-exchange
    // rule 1 holds for it), but the token was issued to the Dispatcher.
    const instance = await dispatchInstance();
    expect(as.kernel.get(instance.missionId)?.client_id).toBe(AGENT_ID);
    const before = countOf(instance.missionId);
    const res = await narrowRequest(instance.token, "agent", dispatcherDpop);
    const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not issued to the requesting client");
    expect(body.access_token).toBeUndefined();
    expect(countOf(instance.missionId)).toBe(before);
  });

  it("wrong key: a DPoP proof under any key but the instance token's is refused and counts nothing", async () => {
    const instance = await selfDispatchInstance();
    const before = countOf(instance.missionId);
    const res = await narrowRequest(instance.token, "dispatcher", otherDpop);
    const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("does not match the subject_token confirmation key");
    expect(body.access_token).toBeUndefined();
    expect(countOf(instance.missionId)).toBe(before);
  });

  it.each([
    ["suspended", "suspend", "suspended", "suspended"],
    ["revoked", "revoke", "revoked", "terminated (revoked)"],
    ["completed", "complete", "completed", "terminated (completed)"],
  ] as const)(
    "inactive Mission: an instance %s is refused invalid_request with its mission_error or mission_refusal, and no narrowed token is issued or counted (D369)",
    async (_label, operation, missionError, lifecycleState) => {
      const instance = await selfDispatchInstance();
      as.kernel.transition(instance.missionId, operation);
      const before = countOf(instance.missionId);
      const res = await narrowRequest(instance.token, "dispatcher", dispatcherDpop);
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        mission_error?: string; mission_refusal?: string;
        access_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
      expect(body.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);
      expect(body.error_description).toBe(`mission ${instance.missionId} is ${lifecycleState}`);
      expect(body.access_token).toBeUndefined();
      expect(countOf(instance.missionId)).toBe(before);
    },
  );
});

describe("the release fence on the Dispatch Handoff (@spec mission#issuance-gating, #250)", () => {
  const settled = async (res: Response): Promise<{ status: number; body: Record<string, unknown> }> => ({
    status: res.status,
    body: (await res.json()) as Record<string, unknown>,
  });
  /** The consumed-grant row for `grant`'s jti, if any. */
  const takenRow = (grant: string) =>
    as.kernel.dispatchHandoffs.db
      .prepare("SELECT state FROM dispatch_handoff_consumed WHERE jti = ?")
      .get(decodeJwt(grant).jti as string) as { state: string } | undefined;

  it("Dispatch Handoff exchange: a revocation committed after the exchange's state check, while the request-path drain runs, is refused invalid_request with mission_error revoked and no token member (D369)", async () => {
    const instance = await dispatchInstance();
    const before = as.kernel.get(instance.missionId)?.derivation_count;
    // The handoff grant is signed by the handler, not saved through the
    // provider, so the commit lands in the drain, on the instance.
    const committed = commitDuringDrain(as, "revoke", () => instance.missionId);
    let res: { status: number; body: Record<string, unknown> };
    try {
      res = await settled(await handoff(instance.token));
    } finally {
      committed.disarm();
    }
    expect(committed.missionId()).toBe(instance.missionId);
    expect(as.kernel.get(instance.missionId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal(res, "invalid_request");
    // The fence's own refusal, not the exchange's state check.
    expect(res.body.error_description).toContain("before its token was released");
    // The exchange's derivation was counted before the fence and stays spent,
    // as the redemption's does: whether a fence refusal returns it is #935's.
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe((before ?? 0) + 1);
  });

  it("Dispatch Handoff redemption: a revocation committed after the save-time gate and the signature is refused invalid_grant with mission_error revoked and no token member; the grant stays consumed and its derivation counted, and a retry is refused invalid_grant with mission_error revoked, the ended Mission read before the grant's consumption (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", async () => {
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    const before = as.kernel.get(instance.missionId)?.derivation_count as number;
    const committed = commitAtNextIssue(as, "revoke");
    let res: { status: number; body: Record<string, unknown> };
    try {
      res = await settled(await redeem(grant));
    } finally {
      committed.disarm();
    }
    // The commit fired inside the token's save, so the save-time gate had passed.
    expect(committed.missionId()).toBe(instance.missionId);
    expect(as.kernel.get(instance.missionId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal(res, "invalid_grant");
    // What is spent: the handler released its derivation reservation and
    // confirmed the grant before the fence, so the refused redemption counted
    // one derivation and consumed the grant. A retry of the same grant meets
    // the ended Mission first (D1417 call 8): invalid_grant with its
    // mission_error, the grant still consumed.
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
    expect(takenRow(grant)?.state).toBe("consumed");
    const retry = await settled(await redeem(grant));
    expect(retry.status, JSON.stringify(retry.body)).toBe(400);
    expect(retry.body.error).toBe("invalid_grant");
    expect(retry.body.mission_error).toBe("revoked");
    expect(retry.body.access_token).toBeUndefined();
    expect(takenRow(grant)?.state).toBe("consumed");
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
  });
});

describe("Dispatch Handoff: the exchange is one counted derivation (@spec derivation-limits#refresh-and-exchange, mission-template#handoff-request, #1648)", () => {
  const countOf = (missionId: string) => as.kernel.get(missionId)?.derivation_count ?? 0;

  it("each successful exchange counts once against the instance, apart from its redemption, which counts one more", async () => {
    const instance = await dispatchInstance();
    const c0 = countOf(instance.missionId);
    const first = await handoff(instance.token);
    const firstBody = (await first.json()) as { access_token: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    expect(countOf(instance.missionId)).toBe(c0 + 1);
    const second = await handoff(instance.token);
    expect(second.status).toBe(200);
    expect(countOf(instance.missionId)).toBe(c0 + 2);
    expect((await redeem(firstBody.access_token)).status).toBe(200);
    expect(countOf(instance.missionId)).toBe(c0 + 3);
  });

  it("an exchange refused before admission counts nothing: a wrong key, a wrong client, a suspended instance", async () => {
    const instance = await dispatchInstance();
    const c0 = countOf(instance.missionId);
    expect((await err(await handoff(instance.token, {}, "dispatcher", otherDpop))).error).toBe("invalid_request");
    expect((await err(await handoff(instance.token, {}, "agent", dispatcherDpop))).error).toBe("invalid_request");
    as.kernel.transition(instance.missionId, "suspend");
    const suspended = await err(await handoff(instance.token));
    expect(suspended.error).toBe("invalid_request");
    expect(suspended.mission_refusal).toBe("suspended");
    expect(countOf(instance.missionId)).toBe(c0);
  });

  it("at the instance's limit the exchange is refused invalid_request with mission_refusal derivations_exhausted, issuing no grant and counting nothing; below it the same request succeeds", async () => {
    const instance = await dispatchInstance();
    const c0 = countOf(instance.missionId);
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = derivation_count WHERE id = ?").run(instance.missionId);
    const res = await handoff(instance.token);
    const body = (await res.json()) as { error?: string; mission_error?: string; mission_refusal?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_refusal).toBe("derivations_exhausted");
    expect(body.access_token).toBeUndefined();
    expect(countOf(instance.missionId)).toBe(c0);
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = derivation_count + 1 WHERE id = ?").run(instance.missionId);
    expect((await handoff(instance.token)).status).toBe(200);
    expect(countOf(instance.missionId)).toBe(c0 + 1);
  });
});

/**
 * @spec derivation-limits#counted-operations (#935, D942): a derivation that
 * fails in process before its artifact is delivered is not counted. Each
 * Dispatch Handoff leg settles its FRESH reservation with the response: a 200
 * releases it as accepted, and a request that fails after the handler (here a
 * request-path drain that throws, which answers 500 with no token) settles it
 * as not accepted, returning the count exactly once. A held reservation a
 * retry replays, a fence refusal after a 200 and an ambiguous delivery keep
 * their counts (D771, D772, D874).
 */
describe("the Dispatch Handoff settles a known in-process failure before delivery (@spec derivation-limits#counted-operations, #935, D942)", () => {
  /** The next request-path drain throws, once. */
  const drainThrowsOnce = () => {
    const drain = as.kernel.drainLifecycleOutbox.bind(as.kernel);
    let thrown = false;
    const spy = vi.spyOn(as.kernel, "drainLifecycleOutbox").mockImplementation(async () => {
      if (!thrown) {
        thrown = true;
        throw new Error("injected: the request-path drain failed");
      }
      return drain();
    });
    return { thrown: () => thrown, disarm: () => spy.mockRestore() };
  };
  /** The derivation reservations a Mission holds under an operation prefix, in creation order. */
  const reservations = (missionId: string, prefix: string) =>
    as.kernel.db
      .prepare(
        "SELECT state, settled_by FROM derivation_reservations WHERE mission_id = ? AND operation_id LIKE ? ORDER BY rowid",
      )
      .all(missionId, `${prefix}%`) as Array<{ state: string; settled_by: string | null }>;
  const consumed = (grant: string) =>
    as.kernel.dispatchHandoffs.db
      .prepare("SELECT state FROM dispatch_handoff_consumed WHERE jti = ?")
      .get(decodeJwt(grant).jti as string) as { state: string } | undefined;
  /** The post-handler failure: Koa's own 500, which carries no token. */
  const expectNoTokenFailure = async (res: Response) => {
    const text = await res.text();
    expect(res.status, text).toBe(500);
    expect(text).toBe("Internal Server Error");
  };

  it("Dispatch Handoff exchange: a 200 releases its reservation and counts once; a drain failure after the handler answers 500 with no grant and settles the reservation as not accepted, returning the count once", async () => {
    const instance = await dispatchInstance();
    const before = as.kernel.get(instance.missionId)?.derivation_count ?? 0;
    // Control: a successful exchange counts once and its reservation is released.
    const ok = await handoff(instance.token);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
    expect(reservations(instance.missionId, "dispatch-handoff-exchange:")).toEqual([
      { state: "released", settled_by: null },
    ]);

    const drain = drainThrowsOnce();
    try {
      await expectNoTokenFailure(await handoff(instance.token));
    } finally {
      drain.disarm();
    }
    expect(drain.thrown()).toBe(true);
    // The failed exchange returned its count, exactly once.
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
    expect(reservations(instance.missionId, "dispatch-handoff-exchange:")).toEqual([
      { state: "released", settled_by: null },
      { state: "refunded", settled_by: "as:in-process-failure" },
    ]);
  });

  it("Dispatch Handoff redemption: a drain failure after the handler answers 500 with no token and settles its fresh reservation as not accepted, returning the count once; the grant stays consumed, so a retry is refused as already redeemed", async () => {
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    const before = as.kernel.get(instance.missionId)?.derivation_count ?? 0;
    const drain = drainThrowsOnce();
    try {
      await expectNoTokenFailure(await redeem(grant));
    } finally {
      drain.disarm();
    }
    expect(drain.thrown()).toBe(true);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    expect(reservations(instance.missionId, "dispatch-handoff:")).toEqual([
      { state: "refunded", settled_by: "as:in-process-failure" },
    ]);
    expect(consumed(grant)?.state).toBe("consumed");
    const retry = await err(await redeem(grant));
    expect(retry.status).toBe(400);
    expect(retry.error_description).toBe("dispatch handoff grant was already redeemed");
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
  });

  it("Dispatch Handoff redemption: a 200 releases its fresh reservation and counts once; a held reservation a retry replays keeps its count though that retry's drain fails", async () => {
    // Control: a successful redemption.
    const first = await dispatchInstance();
    const firstGrant = await grantFor(first);
    const firstBefore = as.kernel.get(first.missionId)?.derivation_count ?? 0;
    const ok = await redeem(firstGrant);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    expect(as.kernel.get(first.missionId)?.derivation_count).toBe(firstBefore + 1);
    expect(reservations(first.missionId, "dispatch-handoff:")).toEqual([{ state: "released", settled_by: null }]);

    // A held reservation: the first attempt fails inside the handler after
    // reserving, which keeps the reservation pending for the retry.
    const instance = await dispatchInstance();
    const grant = await grantFor(instance);
    const before = as.kernel.get(instance.missionId)?.derivation_count ?? 0;
    const real = as.kernel.gateActive.bind(as.kernel);
    let injected = false;
    const gate = vi.spyOn(as.kernel, "gateActive").mockImplementation((id: string) => {
      if (!injected && (as.kernel.get(id)?.derivation_count ?? 0) > before) {
        injected = true;
        throw new GateError("mission_not_active", "injected issuance failure");
      }
      return real(id);
    });
    try {
      expect((await err(await redeem(grant))).status).toBe(400);
    } finally {
      gate.mockRestore();
    }
    expect(injected).toBe(true);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
    // The retry replays the held reservation, and its drain then fails. The
    // count an earlier attempt took stays: a replayed reservation is not
    // settled with this response.
    const drain = drainThrowsOnce();
    try {
      await expectNoTokenFailure(await redeem(grant));
    } finally {
      drain.disarm();
    }
    expect(drain.thrown()).toBe(true);
    expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before + 1);
    expect(reservations(instance.missionId, "dispatch-handoff:")).toEqual([{ state: "released", settled_by: null }]);
  });
});

/**
 * @spec resource-access#resource-contract (#249, D1104): a Dispatch and its
 * handoff carry the template ceiling's reference exactly, from the dispatched
 * instance through the handoff grant to the Agent's redeemed token; a template
 * consented before the payments resource required a reference yields entries
 * that gain none at any hop, though the configuration now requires one, and a
 * handoff request cannot add it.
 */
describe("a Dispatch handoff carries the template ceiling's resource contract reference exactly, and an instance of a template consented without one gains none (@spec resource-access#resource-contract, #249, D1104)", () => {
  type Entries = { authorization_details?: AuthorityEntry[] };
  /** The references of the entries on the payments resource, the one that declares a contract. */
  const paymentsReferences = (entries: readonly AuthorityEntry[] | undefined) =>
    (entries ?? []).filter((e) => e.resource === RESOURCE).map((e) => e.resource_contract);
  const tokenReferences = (jwt: string) => paymentsReferences((decodeJwt(jwt) as Entries).authorization_details);
  const recordReferences = (id: string) => paymentsReferences((as.kernel.get(id) as { authority_set: AuthorityEntry[] }).authority_set);

  async function handoffAndRedeem(instance: Instance) {
    const hb = await handoff(instance.token);
    const handed = (await hb.json()) as { access_token?: string };
    expect(hb.status, JSON.stringify(handed)).toBe(200);
    const rb = await redeem(handed.access_token as string);
    const redeemed = (await rb.json()) as { access_token?: string; authorization_details?: AuthorityEntry[] };
    expect(rb.status, JSON.stringify(redeemed)).toBe(200);
    return { grant: handed.access_token as string, token: redeemed.access_token as string, details: redeemed.authorization_details };
  }

  it("the dispatched instance, the handoff grant and the Agent's redeemed token carry the template ceiling's reference unchanged", async () => {
    const instance = await dispatchInstance();
    const shipped = paymentsReferences(instance.authority);
    expect(shipped.length).toBeGreaterThan(0);
    for (const r of shipped) expect(r).toEqual(currentContractRef({ resource: RESOURCE, actions: ["payments:invoice.read"] }));
    expect(recordReferences(instance.missionId)).toEqual(shipped);
    const hop = await handoffAndRedeem(instance);
    expect(tokenReferences(hop.grant)).toEqual(shipped);
    expect(tokenReferences(hop.token)).toEqual(shipped);
    expect(paymentsReferences(hop.details)).toEqual(shipped);
  });

  it("an instance of a template consented before the cutover carries none at any hop, under the configuration now requiring one", async () => {
    const instance = await dispatchInstance(undefined, undefined, contractsRequiring([]));
    const none = paymentsReferences(instance.authority);
    expect(none.length).toBeGreaterThan(0);
    expect(none.every((r) => r === undefined)).toBe(true);
    expect(recordReferences(instance.missionId)).toEqual(none);
    const hop = await handoffAndRedeem(instance);
    expect(tokenReferences(hop.grant)).toEqual(none);
    expect(tokenReferences(hop.token)).toEqual(none);
    expect(paymentsReferences(hop.details)).toEqual(none);
  });

  it("refuses invalid_authorization_details, minting no grant, a handoff that restates the current reference on an instance without one: a request never adds it", async () => {
    const instance = await dispatchInstance(undefined, undefined, contractsRequiring([]));
    const restated = instance.authority.map((e) => pinnedToCurrentContract(e));
    expect(paymentsReferences(restated).every((r) => r !== undefined)).toBe(true);
    const hb = await handoff(instance.token, { authorization_details: JSON.stringify(restated) });
    const body = (await hb.json()) as { error?: string; access_token?: string };
    expect(hb.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_authorization_details");
    expect(body.access_token).toBeUndefined();
  });
});

describe("the handoff grant is a grant for another client (@spec mission-template#handoff-grant, mission-base#another-client, #2095, D1386)", () => {
  /** `instance`'s token claims, re-signed to expire at `exp` and recorded as issued under its grant. */
  const reissued = async (instance: Instance, exp: number): Promise<string> => {
    const { iat: _iat, exp: _exp, jti: _jti, nbf: _nbf, ...claims } = decodeJwt(instance.token) as Record<string, unknown>;
    return issuedAsInstance(await forge(claims, "at+jwt", exp), instance);
  };

  it("source expiry: a grant requested with a subject token that expires first ends with that token, and is not redeemable after it", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(FIXED_NOW_MS);
    try {
      const instance = await dispatchInstance();
      const sourceExp = Math.floor(FIXED_NOW_MS / 1000) + 60;
      expect(sourceExp).toBeLessThan(Math.floor(FIXED_NOW_MS / 1000) + MAX_DISPATCH_HANDOFF_LIFETIME_S);
      const res = await handoff(await reissued(instance, sourceExp));
      const body = (await res.json()) as { access_token: string; expires_in: number; issued_token_type: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.issued_token_type).toBe(DISPATCH_HANDOFF_TOKEN_TYPE);
      expect(decodeJwt(body.access_token).exp).toBe(sourceExp);
      expect(body.expires_in).toBe(60);
      // The grant's exp bounds only when it can be redeemed: a grant redeemed
      // in time yields an access token under the instance's issuance rules,
      // which can outlive the grant and its source (RFC 7523 Section 3).
      const second = (await (await handoff(await reissued(instance, sourceExp))).json()) as { access_token: string };
      const redeemed = await redeem(second.access_token);
      const redeemedBody = (await redeemed.json()) as { access_token: string };
      expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
      expect(decodeJwt(redeemedBody.access_token).exp as number).toBeGreaterThan(sourceExp);
      // One second after the source token: well within the handoff's own
      // maximum lifetime, so only the source bound refuses it.
      vi.setSystemTime(FIXED_NOW_MS + 61 * 1000);
      const late = await err(await redeem(body.access_token));
      expect(late.status).toBe(400);
      expect(late.error).toBe("invalid_grant");
    } finally {
      vi.useRealTimers();
    }
  });

  it("source expiry: a subject token with no exp is refused invalid_request, issuing no grant and counting nothing", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const { iat: _iat, exp: _exp, jti: _jti, nbf: _nbf, ...claims } = decodeJwt(instance.token) as Record<string, unknown>;
      const noExp = await new SignJWT(claims)
        .setProtectedHeader({ alg: TOPOLOGY.keys.asToken.alg, kid: TOPOLOGY.keys.asToken.kid, typ: "at+jwt" })
        .setIssuedAt()
        .setJti(crypto.randomUUID())
        .sign(tokenKey);
      const before = as.kernel.get(instance.missionId)?.derivation_count;
      const res = await err(await handoff(issuedAsInstance(noExp, instance)));
      expect(res.status, JSON.stringify(res)).toBe(400);
      expect(res.error).toBe("invalid_request");
      expect(res.error_description).toBe("subject_token carries no expiry to bound the handoff grant");
      expect(res.mission_error).toBeUndefined();
      expect(res.mission_refusal).toBeUndefined();
      expect(as.kernel.get(instance.missionId)?.derivation_count).toBe(before);
    });
  });

  it("source expiry after the gate (@spec mission-base#exchange steps 4 and 5): an expired subject token, or one with under one second left, is refused invalid_request with neither Mission member under an active instance, and with the instance's mission_error under a revoked or expired one; none issues a grant or counts anything", async () => {
    await atFixedInstant(async () => {
      const nowS = Math.floor(FIXED_NOW_MS / 1000);
      const active = await dispatchInstance();
      const count = as.kernel.get(active.missionId)?.derivation_count;
      for (const exp of [nowS - 10, nowS]) {
        const expired = await err(await handoff(await reissued(active, exp)));
        expect(expired.status, JSON.stringify(expired)).toBe(400);
        expect(expired.error).toBe("invalid_request");
        expect(expired.error_description).toBe("subject_token has expired");
        expect(expired.mission_error).toBeUndefined();
        expect(expired.mission_refusal).toBeUndefined();
      }
      // Half a second before its exp: unexpired, with under one whole second left.
      const lastSecond = await reissued(active, nowS + 1);
      vi.setSystemTime(FIXED_NOW_MS + 500);
      const tooLate = await err(await handoff(lastSecond));
      vi.setSystemTime(FIXED_NOW_MS);
      expect(tooLate.status, JSON.stringify(tooLate)).toBe(400);
      expect(tooLate.error).toBe("invalid_request");
      expect(tooLate.error_description).toBe("subject_token has expired");
      expect(tooLate.mission_error).toBeUndefined();
      expect(tooLate.mission_refusal).toBeUndefined();
      expect(as.kernel.get(active.missionId)?.derivation_count).toBe(count);

      const revoked = await dispatchInstance();
      const revokedToken = await reissued(revoked, nowS - 10);
      as.kernel.transition(revoked.missionId, "revoke");
      const revokedCount = as.kernel.get(revoked.missionId)?.derivation_count;
      const ended = await err(await handoff(revokedToken));
      expect(ended.status, JSON.stringify(ended)).toBe(400);
      expect(ended.error).toBe("invalid_request");
      expect(ended.mission_error).toBe("revoked");
      expect(ended.mission_refusal).toBeUndefined();
      expect(as.kernel.get(revoked.missionId)?.derivation_count).toBe(revokedCount);

      // A token that expires with its instance: the instance's expiry answers.
      const lapsed = await dispatchInstance();
      const lapsedToken = await reissued(lapsed, nowS - 10);
      as.kernel.db.prepare("UPDATE missions SET expires_at = ? WHERE id = ?").run(new Date((nowS - 10) * 1000).toISOString(), lapsed.missionId);
      const lapsedCount = as.kernel.get(lapsed.missionId)?.derivation_count;
      const withIt = await err(await handoff(lapsedToken));
      expect(withIt.status, JSON.stringify(withIt)).toBe(400);
      expect(withIt.error).toBe("invalid_request");
      expect(withIt.mission_error).toBe("expired");
      expect(withIt.mission_refusal).toBeUndefined();
      expect(as.kernel.get(lapsed.missionId)?.derivation_count).toBe(lapsedCount);
    });
  });

  it("redemption authenticates the client the grant names: the Agent's client_id with a DPoP proof and no client authentication is refused invalid_client, and the grant stays redeemable", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const grant = ((await (await handoff(instance.token)).json()) as { access_token: string }).access_token;
      const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
        fetch(TOKEN_ENDPOINT, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(agentDpop, extra) },
          body: new URLSearchParams({ grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant, client_id: AGENT_ID }).toString(),
        });
      let res = await send();
      const nonce = res.headers.get("dpop-nonce");
      if (res.status === 400 && nonce) res = await send({ nonce });
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, JSON.stringify(body)).toBe(401);
      expect(body.error).toBe("invalid_client");
      expect(body.access_token).toBeUndefined();
      expect((await redeem(grant)).status).toBe(200);
    });
  });

  it("resource use: a resource server validating a JWT access token rejects the handoff grant (RFC 9068 Section 4), and introspection reports it inactive with no Mission data", async () => {
    await atFixedInstant(async () => {
      const instance = await dispatchInstance();
      const grant = ((await (await handoff(instance.token)).json()) as { access_token: string }).access_token;
      const jwks = (await (await fetch(`${ISSUER}/jwks`)).json()) as { keys: never[] };
      await expect(
        jwtVerify(grant, createLocalJWKSet(jwks as never), { issuer: ISSUER, audience: RESOURCE, typ: "at+jwt" }),
      ).rejects.toThrow();
      const introspected = await fetch(`${ISSUER}/introspect`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          authorization: `Basic ${Buffer.from("rs-payments:dev-introspection-rs-payments").toString("base64")}`,
        },
        body: new URLSearchParams({ token: grant }).toString(),
      });
      expect(introspected.status).toBe(200);
      expect(await introspected.json()).toEqual({ active: false });
      expect((await redeem(grant)).status).toBe(200);
    });
  });
});
