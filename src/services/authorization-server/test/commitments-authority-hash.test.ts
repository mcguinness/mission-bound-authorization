/**
 * @spec commitments#authority-commitment (#2095): an authorization server
 * that emits a Mission's `authority_hash` resolves it from the Mission's
 * recorded Approved Authority, never from the subset a token carries. One
 * Mission approves two entries; it issues a token carrying both, a token
 * narrowed to one entry by the base's Token Exchange, and a token narrowed to
 * the other by refresh. Introspection emits the same `authority_hash` for all
 * three, the anchor over the recorded set, and never the anchor over a
 * token's own subset.
 *
 * The Mission Record configuration. The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import type { Server } from "node:http";
import { authorityHash, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE, INTROSPECTION_PRINCIPALS, type IntrospectionPrincipal } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, type AuthorityEntry, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const PORT = 15983;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SESSIONS = new ApprovalSessionStore();
const VERIFIER = "commitments-authority-hash-verifier-0123456789-0123456789";
/** The payments resource's introspecting principal, which holds the `provenance` disclosure privilege. */
const RS_PAYMENTS = INTROSPECTION_PRINCIPALS.find((p) => p.principal_id === "rs-payments") as IntrospectionPrincipal;

/** Two approved entries, each a narrowing target of its own. */
const READ = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } };
const LIST = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.list"], constraints: { vendors: ["acme"] } };

type Reply = { status: number; body: Record<string, unknown> };

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
let dpopKeys: { privateKey: CryptoKey; publicKey: CryptoKey };

beforeAll(async () => {
  expect(RS_PAYMENTS.disclose).toContain("provenance");
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    issuer: ISSUER,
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

/** A token endpoint request as the client, under its DPoP key, retried once with a nonce. */
async function token(params: Record<string, string>): Promise<Reply> {
  const body = new URLSearchParams(params);
  body.set("client_assertion", await assertion());
  body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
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
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** PAR with both entries, then approval: the Mission and its code. */
async function approvedCode(): Promise<{ missionId: string; code: string }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_expires_in: "3600",
      mission_intent: JSON.stringify({ intent: { goal: "Read and list Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
      authorization_details: JSON.stringify([READ, LIST]),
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
  expect(record).toBeDefined();
  return { missionId: record?.id as string, code: new URL(location).searchParams.get("code") as string };
}

/** The RFC 7662 introspection response for `accessToken`, as the payments resource's principal. */
async function introspect(accessToken: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${ISSUER}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${RS_PAYMENTS.principal_id}:${RS_PAYMENTS.secret}`).toString("base64")}`,
    },
    body: new URLSearchParams({ token: accessToken }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body.active, JSON.stringify(body)).toBe(true);
  return body;
}

/** The entries an access token carries, as issued. */
const carried = (accessToken: string): AuthorityEntry[] => decodeJwt(accessToken).authorization_details as AuthorityEntry[];

describe("the authority commitment is resolved from the recorded Approved Authority (@spec commitments#authority-commitment, #2095)", () => {
  it("emits one authority_hash, the anchor over the recorded Approved Authority, for a full token, a token narrowed by Token Exchange and a token narrowed by refresh, never the anchor over a token's own subset (@spec commitments#authority-commitment, #2095)", async () => {
    const { missionId, code } = await approvedCode();
    const record = as.kernel.get(missionId);
    expect(record).toBeDefined();
    const recorded = record?.authority_set as AuthorityEntry[];
    expect(recorded).toHaveLength(2);
    // The value the server must emit: the anchor over the recorded set,
    // computed here from that set, never read from the record's own member.
    const expected = authorityHash(ISSUER, recorded as unknown as JsonValue[]);

    // A token carrying both entries.
    const first = await token({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE });
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const full = first.body.access_token as string;
    const both = carried(full);
    expect(both).toHaveLength(2);
    const readEntry = both.find((e) => e.actions.includes("payments:invoice.read")) as AuthorityEntry;
    const listEntry = both.find((e) => e.actions.includes("payments:invoice.list")) as AuthorityEntry;
    expect(readEntry).toBeDefined();
    expect(listEntry).toBeDefined();

    // A token narrowed to the read entry by the base's Token Exchange.
    const exchanged = await token({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: full,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      authorization_details: JSON.stringify([readEntry]),
    });
    expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
    const narrowedRead = exchanged.body.access_token as string;

    // A token narrowed to the list entry by refresh (RFC 9396 Section 6.2).
    const refreshed = await token({
      grant_type: "refresh_token",
      refresh_token: first.body.refresh_token as string,
      resource: RESOURCE,
      authorization_details: JSON.stringify([listEntry]),
    });
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    const narrowedList = refreshed.body.access_token as string;

    // The two narrowed tokens carry different, proper subsets of the record.
    const readSubset = carried(narrowedRead);
    const listSubset = carried(narrowedList);
    expect(readSubset.flatMap((e) => e.actions)).toEqual(["payments:invoice.read"]);
    expect(listSubset.flatMap((e) => e.actions)).toEqual(["payments:invoice.list"]);
    const readSubsetHash = authorityHash(ISSUER, readSubset as unknown as JsonValue[]);
    const listSubsetHash = authorityHash(ISSUER, listSubset as unknown as JsonValue[]);
    expect(readSubsetHash).not.toBe(listSubsetHash);
    expect(readSubsetHash).not.toBe(expected);
    expect(listSubsetHash).not.toBe(expected);

    // Each token is of this Mission, and each introspects to the same anchor.
    const emitted: string[] = [];
    for (const accessToken of [full, narrowedRead, narrowedList]) {
      const body = await introspect(accessToken);
      const mission = body.mission as Record<string, unknown>;
      expect(mission.id).toBe(missionId);
      expect(mission.issuer).toBe(ISSUER);
      emitted.push(mission.authority_hash as string);
    }
    expect(emitted).toEqual([expected, expected, expected]);
    expect(emitted).not.toContain(readSubsetHash);
    expect(emitted).not.toContain(listSubsetHash);
  });
});
