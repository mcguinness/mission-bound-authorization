/**
 * @spec intent#envelope (`purpose`), #2095: the Intent's `purpose` can
 * contribute only to a refusal or stricter treatment, and never supplies,
 * widens, or relaxes authority. On the Mission Record configuration two
 * submissions that differ only in `purpose` produce the same approved
 * authority, the same approved audiences, and the same token.
 */

import type { Server } from "node:http";
import { CANONICAL_RESOURCE, SCOPE_PROJECTION } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 14984;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SESSIONS = new ApprovalSessionStore();
const VERIFIER = "intent-purpose-verifier-0123456789-0123456789-0123";
const READ = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] };

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
let dpopKeys: { privateKey: CryptoKey; publicKey: CryptoKey };

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    issuer: ISSUER,
    scopeProjection: SCOPE_PROJECTION as never,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  dpopKeys = await generateKeyPair("ES256", { extractable: true });
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

const assertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);

async function redeem(code: string): Promise<Record<string, unknown>> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: VERIFIER,
    resource: RESOURCE,
    client_assertion: await assertion(),
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  });
  const send = async (extra: Record<string, unknown> = {}) =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpopKeys.publicKey) })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpopKeys.privateKey),
      },
      body: body.toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) {
    body.set("client_assertion", await assertion());
    res = await send({ nonce });
  }
  const reply = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(reply)).toBe(200);
  return reply;
}

/** PAR, approval and code redemption for one Intent; the Mission Record and the first access token's claims. */
async function approve(intent: Record<string, unknown>) {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      resource: RESOURCE,
      mission_expires_in: "3600",
      mission_intent: JSON.stringify({ intent }),
      authorization_details: JSON.stringify([READ]),
      client_assertion: await assertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const pushed = (await par.json()) as Record<string, unknown>;
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: pushed.request_uri as string })}`, { redirect: "manual" });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookie()), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const record = as.kernel.findByApprovalEvent(`apev_${uid}`);
  expect(record?.intent).toEqual(intent);
  const reply = await redeem(new URL(location).searchParams.get("code") as string);
  const claims = decodeJwt(reply.access_token as string);
  return {
    authority_set: record?.authority_set,
    approved_audiences: record?.approved_audiences,
    aud: claims.aud,
    scope: claims.scope,
    authorization_details: claims.authorization_details,
  };
}

describe("the Mission Intent's purpose on the Mission Record configuration (@spec intent#envelope, #2095)", () => {
  it("never supplies, widens or relaxes authority: submissions that differ only in purpose approve the same authority and audiences and issue the same token", async () => {
    const base = { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP };
    const without = await approve(base);
    expect(without.authority_set).toHaveLength(1);
    expect(without.authority_set?.[0]).toMatchObject(READ);
    for (const purpose of ["https://purposes.example/full-account-administration", "urn:example:purpose:unrestricted"]) {
      expect(await approve({ ...base, purpose })).toEqual(without);
    }
  });
});
