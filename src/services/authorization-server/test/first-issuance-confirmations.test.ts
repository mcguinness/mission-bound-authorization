/**
 * @spec mission-intent#confirming, mission-approval-ceremony#confirming
 * (#2095): the token response that first issues tokens under a Mission
 * carries `mission_intent_hash` and `mission_subject` on every creation path
 * this AS serves through its own handlers: the resolving poll of a Deferred
 * Mission Approval and a Mission Template Dispatch, whose lost-response
 * retry answers with the same members. The client compares
 * `mission_intent_hash` with the intent anchor it computes over the Intent it
 * submitted, so each witness computes it that way. The authorization code and
 * device code paths are witnessed in refresh-settlement.test.ts and
 * device-redemption.test.ts, with their refreshes.
 *
 * The file runs on a controlled clock (D1091).
 */
import { type Server } from "node:http";
import { intentHash, type JsonValue } from "@mission/core";
import { DERIVATION_POLICY, demoReconciliationTemplate, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import {
  ALL_PROVIDER_CAPABILITIES,
  buildAuthorizationServer,
  type BuiltAs,
  DEFERRED_GRANT_TYPE,
  type GovernedPolicyRoot,
  governedPolicyConsentDisclosure,
  recordGovernedPolicyConsent,
  type RegisteredActivationPolicy,
} from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { FAR_EXPIRES_AT, FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15533;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource as string;
/** The shipped `service_owned` agent that defers its own approval, and its workload Subject. */
const AGENT = "ledger-reconciler";
const WORKLOAD = "agt_ledger_reconciler";
const VERIFIER = "first-issuance-confirmations-verifier-0123456789-0123";
const READ = ["payments:invoice.list", "payments:invoice.read", "payments:vendor.read"];
const readEntry = (actions: string[] = READ) => ({
  type: "mission_resource_access",
  resource: RESOURCE,
  actions,
  constraints: { vendors: ["acme"] },
});

/** A governed policy root admitting the agent's own Missions. */
const ROOT: GovernedPolicyRoot = {
  admits: { clients: [AGENT], subjects: [WORKLOAD], authority_sources: ["service_owned"] },
  authority_ceiling: [readEntry()] as never,
  lifetime: { max_lifetime_s: 3600 },
  rules: { max_entries: 3 },
  recency: { ceilings: { default: 30 * 86400 }, clock_skew_s: 60 },
  classification: {
    standard: [...READ],
    irreversible_action: ["payments:payment.execute"],
    external_commitment: ["payments:remittance.send"],
  },
};
const ROOT_ID = "urn:root:first-issuance-confirmations";
const held = (doc: GovernedPolicyRoot): RegisteredActivationPolicy => ({
  version: "1",
  content_type: "application/json",
  content: JSON.stringify(doc),
});
const governance: { roots: Record<string, RegisteredActivationPolicy>; approvers: Record<string, string[]> } = {
  roots: { [ROOT_ID]: held(ROOT) },
  approvers: { [ROOT_ID]: ["dana"] },
};

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
let dispatcherKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: { ...TEST_APPROVAL_PRINCIPALS },
    capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "deferred-approval"]),
    governedPolicyApproval: governance,
    activationPolicies: {},
    deferredApproval: { pendingLifetimeS: 600, maxPendingPerClient: 3 },
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  agentKey = (await importJWK(as.ledgerReconcilerClientJwk as never, "ES256")) as CryptoKey;
  dispatcherKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  recordGovernedPolicyConsent(as.kernel, {
    root: { id: ROOT_ID, version: "1" },
    approver: { iss: ISSUER, sub: "dana" },
    consentEventId: `gpce-${ROOT_ID}`,
    disclosure: governedPolicyConsentDisclosure(as.kernel, { id: ROOT_ID, version: "1" }).commitment,
  });
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
});

/** private_key_jwt client authentication as `client`. */
async function clientAuth(client: string, key: CryptoKey): Promise<Record<string, string>> {
  return {
    client_assertion: await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
      .setIssuer(client)
      .setSubject(client)
      .setAudience(ISSUER)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(key),
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  };
}

type Keys = { privateKey: CryptoKey; jwk: JWK };
const newKeys = async (): Promise<Keys> => {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
};

/** POST /token as `client` with a DPoP proof under `keys`, retrying once with a nonce the AS requires. */
async function token(
  params: Record<string, string>,
  keys: Keys,
  client: string,
  key: CryptoKey,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const htu = `${ISSUER}/token`;
  const send = async (nonce?: string) =>
    fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu, htm: "POST", ...(nonce ? { nonce } : {}) })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(keys.privateKey),
      },
      body: new URLSearchParams({ ...params, ...(await clientAuth(client, key)) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/**
 * The agent's deferred front channel: PAR with `completion_mode=deferred`,
 * the authorization request and its interaction with no End-User present,
 * then the pending-request code's redemption. Returns the deferral code.
 */
async function openDeferral(intent: Record<string, unknown>, keys: Keys): Promise<string> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString(
    "base64url",
  );
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: AGENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_intent: JSON.stringify({ intent }),
      authorization_details: JSON.stringify([readEntry(["payments:invoice.read"])]),
      completion_mode: "deferred",
      ...(await clientAuth(AGENT, agentKey)),
    }).toString(),
  });
  const pushed = (await par.json()) as { request_uri: string };
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: AGENT, request_uri: pushed.request_uri })}`, {
    redirect: "manual",
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (!location.startsWith(REDIRECT_URI)) {
    expect(location, "the front channel ended before the redirect").not.toBe("");
    res = await fetch(new URL(location, ISSUER), { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code");
  expect(code, location).toBeTruthy();
  const redeemed = await token(
    {
      grant_type: "authorization_code",
      code: code as string,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      completion_mode: "deferred",
    },
    keys,
    AGENT,
    agentKey,
  );
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(400);
  expect(redeemed.body.error).toBe("authorization_pending");
  return redeemed.body.deferral_code as string;
}

let templateSeq = 0;

/** A fresh read-only reconciliation template (the demo body under a unique approval_event_id). */
async function createTemplate(): Promise<string> {
  const res = await fetch(`${ISSUER}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({
      ...demoReconciliationTemplate(ISSUER),
      approval_event_id: `first-issuance-tmpl-${templateSeq++}`,
    }),
  });
  const body = (await res.json()) as { template_id?: string };
  expect(res.status, JSON.stringify(body)).toBe(201);
  return body.template_id as string;
}

describe("the first issuance under a Mission confirms its Intent and Subject on every creation path (@spec mission-intent#confirming, mission-approval-ceremony#confirming, #2095)", () => {
  it("the resolving poll of a deferred Mission approval carries mission_intent_hash over the submitted Intent and the workload Subject as mission_subject", async () => {
    const intent = {
      goal: "Reconcile Acme invoices against the ledger",
      target_resources: [RESOURCE],
      expires_at: FIXTURE_EXPIRES_AT,
    };
    const keys = await newKeys();
    const deferralCode = await openDeferral(intent, keys);
    const delivered = await token({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: deferralCode }, keys, AGENT, agentKey);
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    expect(delivered.body.mission_intent_hash).toBe(intentHash(ISSUER, intent as unknown as JsonValue));
    expect(delivered.body.mission_subject).toEqual({ iss: ISSUER, sub: WORKLOAD });
  });

  it("a Dispatch's token response carries mission_intent_hash over the dispatched Intent and the instance's Subject, and its lost-response retry carries the same members", async () => {
    const templateId = await createTemplate();
    const intent = { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXPIRES_AT };
    const keys = await newKeys();
    const params = {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: templateId,
      mission_intent: JSON.stringify({ intent }),
      dispatch_event_id: `first-issuance-dispatch-${templateSeq}`,
    };
    const dispatched = await token(params, keys, "ap-agent", dispatcherKey);
    expect(dispatched.status, JSON.stringify(dispatched.body)).toBe(200);
    const subject = as.kernel.get(dispatched.body.mission_id as string)?.subject.sub;
    expect(subject).toEqual(expect.any(String));
    expect(dispatched.body.mission_intent_hash).toBe(intentHash(ISSUER, intent as unknown as JsonValue));
    expect(dispatched.body.mission_subject).toEqual({ iss: ISSUER, sub: subject });

    const retried = await token(params, keys, "ap-agent", dispatcherKey);
    expect(retried.status, JSON.stringify(retried.body)).toBe(200);
    expect(retried.body.mission_id).toBe(dispatched.body.mission_id);
    expect(retried.body.access_token).toBe(dispatched.body.access_token);
    expect(retried.body.mission_intent_hash).toBe(dispatched.body.mission_intent_hash);
    expect(retried.body.mission_subject).toEqual(dispatched.body.mission_subject);
  });
});
