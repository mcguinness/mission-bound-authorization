/**
 * @spec commitments#construction, commitments#canonicalization (#2095): the
 * commitment construction as the authorization server applies it. Each anchor
 * the server emits is the SHA-256 of the JCS form of the envelope
 * `{ "typ", "iss", "value" }`, written `sha-256:` and base64url, and each
 * committed array keeps its recorded order wherever the server emits it.
 *
 * The expected anchors are computed here from the canonical bytes, with no
 * code of the server's: the envelope is written member by member in JCS
 * order, the committed value is serialized by the small canonicalizer below,
 * and the digest is node:crypto's. The Mission Record configuration. The file
 * runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createHash } from "node:crypto";
import type { Server } from "node:http";
import { CANONICAL_RESOURCE, INTROSPECTION_PRINCIPALS, type IntrospectionPrincipal } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const PORT = 15971;
const ISSUER = `http://localhost:${PORT}`;
const RECORDS = `${ISSUER}/missions`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SESSIONS = new ApprovalSessionStore();
const VERIFIER = "commitment-construction-verifier-0123456789-0123456789";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** The payments resource's introspecting principal, which holds the `provenance` disclosure privilege. */
const RS_PAYMENTS = INTROSPECTION_PRINCIPALS.find((p) => p.principal_id === "rs-payments") as IntrospectionPrincipal;

/**
 * Two entries, and arrays inside them, in an order no sorting yields: the
 * second entry's JCS form sorts before the first's, and each `actions` and
 * `vendors` array is in descending order. The first carries a non-ASCII
 * string and an integer, which JCS writes as they are. The proposal is
 * recorded as submitted; policy narrows the approved `vendors` to `acme`.
 */
const FIRST = {
  type: "mission_resource_access",
  resource: RESOURCE,
  actions: ["payments:invoice.read", "payments:invoice.list"],
  constraints: { vendors: ["zürich-gmbh", "globex", "acme"] },
  delegation: { max_depth: 2 },
};
const SECOND = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.list"], constraints: { vendors: ["acme"] } };
const INTENT = { goal: "Read and list invoices", target_resources: [RESOURCE], expires_at: FAR_EXP };

type Json = Record<string, unknown>;
type Reply = { status: number; body: Json };

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
let dpopKeys: { privateKey: CryptoKey; publicKey: CryptoKey };

beforeAll(async () => {
  expect(RS_PAYMENTS.disclose).toContain("provenance");
  as = await buildAuthorizationServer({
    missionRecords: {
      // The Mission's own client, authorized for the Approved Authority on the Mission Record endpoint.
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], approvedAuthority: true, audiences: [RESOURCE] }],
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

/**
 * JCS (RFC 8785) for the values this file commits: strings, arrays, objects
 * and safe integers. Members are sorted by UTF-16 code units; strings are
 * written as JSON.stringify writes them, which for these values, with no
 * control characters or lone surrogates, is JCS's form, non-ASCII
 * characters unescaped; arrays keep their order.
 */
function jcs(v: unknown): string {
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    expect(Number.isSafeInteger(v)).toBe(true);
    return String(v);
  }
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (v !== null && typeof v === "object") {
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs((v as Json)[k])}`).join(",")}}`;
  }
  throw new Error(`no JCS form here for ${String(v)}`);
}

/** The anchor over `value` under `typ` and `iss`: the envelope's canonical bytes, SHA-256, `sha-256:` and base64url. */
function anchor(typ: string, iss: string, value: unknown): string {
  const canonical = `{"iss":${JSON.stringify(iss)},"typ":${JSON.stringify(typ)},"value":${jcs(value)}}`;
  return `sha-256:${createHash("sha256").update(canonical, "utf8").digest("base64url")}`;
}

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
  body.set("client_assertion_type", JWT_BEARER);
  const send = async (extra: Json = {}) =>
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
  return { status: res.status, body: (await res.json()) as Json };
}

/** PAR with the Intent and both entries, then approval: the Mission and its code. */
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
      mission_intent: JSON.stringify({ intent: INTENT }),
      authorization_details: JSON.stringify([FIRST, SECOND]),
      client_assertion: await assertion(),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  const pushed = (await par.json()) as Json;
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
async function introspect(accessToken: string): Promise<Json> {
  const res = await fetch(`${ISSUER}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${RS_PAYMENTS.principal_id}:${RS_PAYMENTS.secret}`).toString("base64")}`,
    },
    body: new URLSearchParams({ token: accessToken }).toString(),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body.active, JSON.stringify(body)).toBe(true);
  return body;
}

/** The Mission Record endpoint's GET for one Mission, as its own client with a `mission:read` token. */
async function readRecord(missionId: string): Promise<Json> {
  const issued = await fetch(`${ISSUER}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: RECORDS,
      scope: "mission:read",
      client_assertion: await assertion(),
      client_assertion_type: JWT_BEARER,
    }),
  });
  const tokenBody = (await issued.json()) as Json;
  expect(issued.status, JSON.stringify(tokenBody)).toBe(200);
  const res = await fetch(`${RECORDS}/${encodeURIComponent(missionId)}`, {
    headers: { authorization: `Bearer ${String(tokenBody.access_token)}`, accept: "application/json" },
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return body;
}

const ANCHOR_SHAPE = /^sha-256:[A-Za-z0-9_-]{43}$/;

/** A Mission approved through the authorization-code flow, its first token response, and that token's introspection. */
async function issued() {
  const { missionId, code } = await approvedCode();
  const first = await token({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE });
  expect(first.status, JSON.stringify(first.body)).toBe(200);
  const accessToken = first.body.access_token as string;
  const record = as.kernel.get(missionId);
  expect(record).toBeDefined();
  return { missionId, record: record as NonNullable<typeof record>, first: first.body, accessToken, introspected: await introspect(accessToken) };
}

describe("each anchor the authorization server emits is the commitment construction over the value the Mission records (@spec commitments#construction, #2095)", () => {
  it("the intent anchor in the first token response, and the authority and proposal anchors in introspection, are each the SHA-256 of the JCS form of { typ, iss, value }, written sha-256: and base64url, under its own typ and the Mission's issuer (@spec commitments#construction, #2095)", async () => {
    const { record, first, introspected } = await issued();
    const mission = introspected.mission as Json;
    expect(mission.issuer).toBe(ISSUER);
    const emitted = {
      intent: first.mission_intent_hash,
      authority: mission.authority_hash,
      proposal: mission.proposal_hash,
    };
    for (const value of Object.values(emitted)) expect(value).toMatch(ANCHOR_SHAPE);
    expect(emitted.intent).toBe(anchor("mission-intent", ISSUER, record.intent));
    expect(emitted.authority).toBe(anchor("mission-authority-set", ISSUER, record.authority_set));
    expect(emitted.proposal).toBe(anchor("mission-proposed-authority", ISSUER, record.proposed_authority));
    // The typ separates the objects: the proposal's bytes under the authority's typ, or the authority's under the
    // proposal's, is not the anchor the server emits; and the issuer is bound: the same value under another issuer
    // is not it either.
    expect(emitted.proposal).not.toBe(anchor("mission-authority-set", ISSUER, record.proposed_authority));
    expect(emitted.authority).not.toBe(anchor("mission-proposed-authority", ISSUER, record.authority_set));
    expect(emitted.authority).not.toBe(anchor("mission-authority-set", "https://as.example.com", record.authority_set));
    expect(emitted.intent).not.toBe(anchor("mission-intent", "https://as.example.com", record.intent));
  });
});

describe("each committed array keeps its recorded order wherever the authorization server emits it (@spec commitments#canonicalization, #2095)", () => {
  it("the proposal is recorded in its submitted order, and the Approved Authority's entries, and the arrays inside them, keep their recorded order in the token response, the access token, introspection and the Mission Record endpoint, at issuance and after a refresh, and the authority anchor recomputed over each copy is the one the server emits (@spec commitments#canonicalization, #2095)", async () => {
    const { missionId, record, first, accessToken, introspected } = await issued();
    // The proposal is recorded as submitted, compared in order with the literals the client sent.
    expect(record.proposed_authority).toEqual([FIRST, SECOND]);
    const recorded = record.authority_set as unknown[];
    // The approved entries keep the submitted order of the entries and of their actions.
    expect(recorded.map((e) => (e as { actions: string[] }).actions)).toEqual([FIRST.actions, SECOND.actions]);
    // The recorded order is not one a sort yields, so a copy that sorted its entries, or the arrays inside
    // them, would not match it.
    const sortedEntries = [...recorded].sort((a, b) => (jcs(a) < jcs(b) ? -1 : 1));
    expect(jcs(sortedEntries)).not.toBe(jcs(recorded));
    const firstActions = (recorded[0] as { actions: string[] }).actions;
    expect(firstActions).toEqual(["payments:invoice.read", "payments:invoice.list"]);
    expect([...firstActions].sort()).not.toEqual(firstActions);

    const authorityHash = (introspected.mission as Json).authority_hash;
    expect(typeof first.refresh_token, JSON.stringify(Object.keys(first))).toBe("string");
    const refreshed = await token({ grant_type: "refresh_token", refresh_token: first.refresh_token as string, resource: RESOURCE });
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    const missionRecord = await readRecord(missionId);
    const copies: [where: string, value: unknown][] = [
      ["the token response", first.authorization_details],
      ["the access token", decodeJwt(accessToken).authorization_details],
      ["introspection", introspected.authorization_details],
      ["the Mission Record endpoint", missionRecord.authority_set],
      ["the refreshed token response", refreshed.body.authorization_details],
      ["the refreshed access token", decodeJwt(refreshed.body.access_token as string).authorization_details],
    ];
    for (const [where, copy] of copies) {
      // JCS keeps array order and sorts members, so equal canonical forms are equal arrays in equal order.
      expect(jcs(copy), where).toBe(jcs(recorded));
      expect(anchor("mission-authority-set", ISSUER, copy), where).toBe(authorityHash);
    }
    // The Intent and the proposal are emitted here only as their anchors.
    const accessClaims = decodeJwt(accessToken);
    const surfaces: [where: string, value: unknown][] = [
      ["the token response", first],
      ["the access token", accessClaims],
      ["the access token's mission claim", accessClaims.mission],
      ["introspection", introspected],
      ["introspection's mission member", introspected.mission],
      ["the Mission Record endpoint", missionRecord],
      ["the refreshed token response", refreshed.body],
    ];
    for (const [where, emitted] of surfaces) {
      expect(emitted, where).toEqual(expect.any(Object));
      for (const member of ["intent", "mission_intent", "proposed_authority"]) expect(emitted, `${where}: ${member}`).not.toHaveProperty(member);
    }
  });
});

describe("a server that computes the construction where it does not verify the Commitments layer advertises no mission_commitments_supported (@spec commitments#metadata, #2095)", () => {
  it("where the approval page offers a Progressive ceiling, the server still computes each Mission's construction anchors, and advertises neither mission_commitments_supported nor the layers that use the construction (@spec commitments#metadata, #2095)", async () => {
    const other = await buildAuthorizationServer({
      issuer: "http://localhost:0",
      capabilities: new Set(["introspection", "revocation-propagation", "derivation-limits"]),
      // The record policy names this test's own reader, whose registration
      // lists the client credentials grant the policy needs (D1411).
      missionRecords: {
        clients: [{ id: "commitment-construction-reader", scopes: ["mission:read"] }],
        operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ledger-reconciler"] }],
      },
      testClients: [
        {
          client_id: "commitment-construction-reader",
          client_secret: "commitment-construction-reader-secret-0123456789",
          grant_types: ["client_credentials"],
          response_types: [],
          redirect_uris: [],
          token_endpoint_auth_method: "client_secret_basic",
        },
      ],
      serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
      progressive: {
        chainRateBound: { maxDrawdowns: 2, windowSeconds: 3600 },
        actionClasses: { "payments:invoice.read": "consequential_read" },
      },
    });
    const listening = other.provider.listen(0);
    try {
      await new Promise<void>((resolve) => (listening.listening ? resolve() : listening.once("listening", () => resolve())));
      const { port } = listening.address() as { port: number };
      const res = await fetch(`http://localhost:${port}/.well-known/oauth-authorization-server`);
      expect(res.status).toBe(200);
      const meta = (await res.json()) as Json;

      const created = other.kernel.approve({
        intent: { goal: "Reconcile the ledger", target_resources: [RESOURCE], expires_at: FAR_EXP },
        subject: { iss: "http://localhost:0", sub: "agt_ledger_reconciler" },
        approver: { iss: "http://localhost:0", sub: "dana" },
        clientId: "ledger-reconciler",
        proposedAuthority: [SECOND] as never,
        approvalEventId: `apev_${crypto.randomUUID()}`,
      });
      const record = other.kernel.get(created.id);
      expect(record).toBeDefined();
      // The construction is computed here: the anchors the Mission records are the construction's.
      expect(record?.intent_hash).toBe(anchor("mission-intent", "http://localhost:0", record?.intent));
      expect(record?.authority_hash).toBe(anchor("mission-authority-set", "http://localhost:0", record?.authority_set));
      // And the member, with every layer that uses the construction, is withheld.
      for (const member of ["mission_commitments_supported", "mission_intent_supported", "mission_derivation_supported", "mission_binding_profile_supported"]) {
        expect(meta, member).not.toHaveProperty(member);
      }
    } finally {
      listening.close();
    }
  });
});
