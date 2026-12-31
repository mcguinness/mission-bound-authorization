/**
 * @spec expansion#reconciliation check 3, mission#other-types (D1497 F2): an
 * Expansion successor may hold another type's entry naming no action, its
 * class declared, which a distinct Approver approves. Its completion still
 * checks the successor against every restriction of the predecessor that
 * came after adjudication, reading the entry by resource: a containment
 * removal or a discharge at its resource restricts it, whatever actions the
 * removal names, and refuses the completion `authority_restricted_since_approval`;
 * with no restriction at its resource, the successor completes holding it.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, CANONICAL_RESOURCE, DERIVATION_POLICY } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, type BuiltAs, buildAuthorizationServer, conditionDigest, entryDigest, type MissionRecord } from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import type { Json } from "./registered-type-as.helper.js";

/** A deployment-defined type keyed by `resource`, whose definition admits any entry, one naming no action included. */
const KEYED = "https://x.example/types/keyed-voucher";
const keyed = { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true };

const RESOURCE = CANONICAL_RESOURCE;
/** A resource with no resource contract, where only the voucher type is held. */
const HR = "http://localhost:4499/mcp";
const CLIENT = "entry-actions-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const CLOSE_EVENT = "accounting-period-closed";
const CLOSE_POLICY = "close-management-2026-q3";

/** The voucher entries naming no action, at each resource. */
const AT_HR: Json = { type: KEYED, resource: HR };
const AT_RESOURCE: Json = { type: KEYED, resource: RESOURCE };
/** A voucher entry naming an action, at the resource where another names none. */
const ISSUE_AT_HR: Json = { type: KEYED, resource: HR, actions: ["vouchers:issue"] };
const read = (actions: string[], constraints: Json = {}): Json => ({
  type: "mission_resource_access",
  resource: RESOURCE,
  actions,
  constraints: { vendors: ["acme"], ...constraints },
});
/** Read access the close of the period discharges. */
const DISCHARGEABLE = { terminal_when: [{ event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }] };

const servers: Server[] = [];
const sessions = new ApprovalSessionStore();
let as: BuiltAs;
let issuer: string;
let clientKey: CryptoKey;
let dpop: CryptoKeyPair;

beforeAll(async () => {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  servers.push(server);
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const keys = await generateKeyPair("ES256", { extractable: true });
  clientKey = keys.privateKey;
  dpop = await generateKeyPair("ES256", { extractable: true });
  const ceiling = [...DERIVATION_POLICY.ceiling, AT_HR, AT_RESOURCE, ISSUE_AT_HR];
  as = await buildAuthorizationServer({
    issuer,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: sessions,
    additionalAuthorizationDetailsTypes: { [KEYED]: keyed },
    derivationPolicy: { ...DERIVATION_POLICY, ceiling },
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT], ceiling } : e)),
    },
    // The shipped floor, with the voucher type's entries declared reads at
    // both resources (D1497), so Bob, approving for Alice, may approve them;
    // at HR the type also classifies an entry naming `vouchers:issue`.
    approvalFloor: {
      ...APPROVAL_FLOOR,
      classification: [
        ...APPROVAL_FLOOR.classification,
        { type: KEYED, resource: HR, cross_domain: false, actions: { "vouchers:issue": "consequential_read" }, entry_class: "consequential_read" },
        { type: KEYED, resource: RESOURCE, cross_domain: false, actions: {}, entry_class: "consequential_read" },
      ],
    },
    dischargeAuthority: {
      policies: {
        [CLOSE_POLICY]: { mapping_id: "close-management", mapping_version: "1", event_types: [CLOSE_EVENT], principals: ["svc:close-management"] },
      },
    },
    testClients: [
      {
        client_id: CLIENT,
        grant_types: ["authorization_code", "refresh_token", DEFERRED_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
        authorization_details_types: ["mission_resource_access", KEYED],
      },
    ],
  } as never);
  server.on("request", as.provider.callback());
});

afterAll(async () => {
  for (const s of servers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

const clientAssertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);

/** POST /token as the client, with a DPoP proof of its one key, retrying once with a server nonce. */
async function token(params: Record<string, string>): Promise<{ status: number; body: Json }> {
  const send = async (nonce?: string) =>
    fetch(`${issuer}/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htm: "POST", htu: `${issuer}/token`, ...(nonce ? { nonce } : {}) })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpop.privateKey),
      },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Json };
}

/** PAR, Bob's approval for Alice and the code grant: an active Mission holding `entry` (or each of `entry`), and its access token. */
async function predecessor(entry: Json | Json[] = read(["payments:invoice.read"])): Promise<{ id: string; accessToken: string }> {
  const entries = Array.isArray(entry) ? entry : [entry];
  const jar = new Map<string, string>();
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const c of res.headers.getSetCookie()) {
      const [k, ...v] = (c.split(";")[0] as string).split("=");
      jar.set(k as string, v.join("="));
    }
  };
  const verifier = "entry-actions-verifier-0123456789-0123456789-0123456789";
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [...new Set([RESOURCE, ...entries.map((e) => e.resource)])], expires_at: EXPIRES_AT } }),
      authorization_details: JSON.stringify(entries),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const parBody = (await par.json()) as Json;
  expect(par.status, JSON.stringify(parBody)).toBe(201);
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: String(parBody.request_uri) })}`, { redirect: "manual" });
  keep(res);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(sessions, uid, cookie()), "content-type": "application/json" };
  const render_revision = await renderedRevision(issuer, uid, headers);
  res = await fetch(`${issuer}/interaction/${uid}/decide`, { method: "POST", redirect: "manual", headers, body: JSON.stringify({ decision: "approve", render_revision }) });
  keep(res);
  location = res.headers.get("location") as string;
  while (location?.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") as string;
  }
  const issued = await token({
    grant_type: "authorization_code",
    code: new URL(location).searchParams.get("code") as string,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    resource: RESOURCE,
  });
  expect(issued.status, JSON.stringify(issued.body)).toBe(200);
  const claims = decodeJwt(issued.body.access_token as string) as { mission: { id: string } };
  expect(as.kernel.get(claims.mission.id)?.subject.sub).toBe("alice");
  return { id: claims.mission.id, accessToken: issued.body.access_token as string };
}

/** A deferred Expansion of `pred` to `successor`, approved by Bob for Alice over HTTP: its deferral code. */
async function approvedExpansion(pred: { accessToken: string }, successor: Json[]): Promise<string> {
  const opened = await token({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: pred.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices and vouchers", target_resources: [RESOURCE, HR], expires_at: EXPIRES_AT } }),
    authorization_details: JSON.stringify(successor),
    creation_request_id: crypto.randomUUID(),
    completion_mode: "deferred",
  });
  expect([opened.status, opened.body.error], JSON.stringify(opened.body)).toEqual([400, "authorization_pending"]);
  const code = opened.body.deferral_code as string;
  const headers = floorApprovalHeaders(sessions, code, "", { sub: "bob", subject: null });
  const page = await fetch(`${issuer}/expansions/deferrals/${code}`, { headers: { cookie: headers.cookie as string } });
  expect(page.status, (await page.clone().text()).slice(0, 300)).toBe(200);
  const decided = await fetch(`${issuer}/expansions/deferrals/${code}/decide`, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve", render_revision: page.headers.get("x-approval-render-revision") }),
  });
  expect(decided.status, JSON.stringify(await decided.clone().json())).toBe(200);
  return code;
}

/** The client's poll of the approved deferral: the completion's status, error and Expansion status, and the successor's id. */
async function poll(code: string): Promise<{ status: number; error?: unknown; expansion_status?: unknown; successor?: MissionRecord | undefined }> {
  const res = await token({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
  const id = res.status === 200 ? (decodeJwt(res.body.access_token as string) as { mission: { id: string } }).mission.id : undefined;
  return {
    status: res.status,
    ...(res.body.error !== undefined ? { error: res.body.error } : {}),
    ...(res.body.mission_expansion_status !== undefined ? { expansion_status: res.body.mission_expansion_status } : {}),
    ...(id ? { successor: as.kernel.get(id) } : {}),
  };
}

const containAt = (missionId: string, remove: ReadonlyArray<{ readonly resource: string; readonly actions?: readonly string[] }>) =>
  as.kernel.contain(missionId, {
    event: { type: "tainted_read", source: "https://siem.example/detections", observed_at: "2026-07-02T00:00:00Z", event_id: `taint-${crypto.randomUUID()}` },
    remove: remove.map((r) => ({ resource: r.resource, ...(r.actions ? { actions: [...r.actions] } : {}) })),
  });

const REFUSED = { status: 400, error: "access_denied", expansion_status: "authority_restricted_since_approval" };

describe("an Expansion successor holding a declared entry naming no action completes against the predecessor's restrictions since adjudication (@spec expansion#reconciliation, mission#other-types, D1497 F2)", () => {
  it("completes, holding the entry, where no restriction came after adjudication, or only one at another resource", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, after] of [
      ["no restriction", undefined],
      ["containment at another resource", [{ resource: RESOURCE, actions: ["payments:vendor.read"] }]],
    ] as const) {
      const pred = await predecessor();
      const code = await approvedExpansion(pred, [read(["payments:invoice.read"]), AT_HR]);
      if (after) containAt(pred.id, after);
      const done = await poll(code);
      outcomes[label] = { status: done.status, holds: done.successor?.authority_set.some((e) => (e as { type: string }).type === KEYED && e.resource === HR) };
    }
    expect(outcomes).toEqual({
      "no restriction": { status: 200, holds: true },
      "containment at another resource": { status: 200, holds: true },
    });
  });

  it("refuses the completion authority_restricted_since_approval where a containment after adjudication removes any action at the entry's resource, creating no successor", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, remove] of [
      ["an action the entry does not name", [{ resource: HR, actions: ["vouchers:redeem"] }]],
      ["every action", [{ resource: HR }]],
    ] as const) {
      const pred = await predecessor();
      const code = await approvedExpansion(pred, [read(["payments:invoice.read"]), AT_HR]);
      containAt(pred.id, remove);
      const before = as.kernel.allMissions().length;
      outcomes[label] = { ...(await poll(code)), created: as.kernel.allMissions().length - before, predecessor: as.kernel.get(pred.id)?.state };
    }
    expect(outcomes).toEqual({
      "an action the entry does not name": { ...REFUSED, created: 0, predecessor: "active" },
      "every action": { ...REFUSED, created: 0, predecessor: "active" },
    });
  });

  it("refuses the completion authority_restricted_since_approval where the predecessor's entry at the entry's resource is discharged after adjudication, and completes where the discharged entry is at another resource", async () => {
    const discharge = (pred: { id: string }) => {
      const record = as.kernel.get(pred.id) as MissionRecord;
      const entry = record.authority_set.find((e) => e.constraints?.terminal_when !== undefined);
      const condition = entry?.constraints?.terminal_when?.[0];
      if (!entry || !condition) throw new Error("the predecessor holds no dischargeable entry");
      as.kernel.discharge(pred.id, {
        authority: "svc:close-management",
        entry_digest: entryDigest(record.issuer, entry),
        condition_digest: conditionDigest(condition),
        event_type: condition.event_type,
        event_id: `close-${crypto.randomUUID()}`,
      });
    };
    const outcomes: Record<string, unknown> = {};
    for (const [label, voucher] of [
      ["at the discharged entry's resource", AT_RESOURCE],
      ["at another resource", AT_HR],
    ] as const) {
      const pred = await predecessor(read(["payments:invoice.read"], DISCHARGEABLE));
      // The successor's own read entry names another action, so only the voucher entry can meet the discharge.
      const code = await approvedExpansion(pred, [read(["payments:vendor.read"]), voucher]);
      discharge(pred);
      const done = await poll(code);
      outcomes[label] = { status: done.status, error: done.error, expansion_status: done.expansion_status };
    }
    expect(outcomes).toEqual({
      "at the discharged entry's resource": REFUSED,
      "at another resource": { status: 200, error: undefined, expansion_status: undefined },
    });
  });
});

describe("a containment after adjudication that lands on the predecessor's approved entry naming no action removes it whole, so an Expansion successor regaining an action at its resource is refused (@spec expansion#reconciliation, containment#selector-matching, mission#other-types, D1497 F2)", () => {
  it("refuses the completion authority_restricted_since_approval where the predecessor's voucher entry naming no action is contained after adjudication for an action the successor's voucher entry does not name, creating no successor, and completes with no containment", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, remove] of [
      ["no containment", undefined],
      ["contained for another action", [{ resource: HR, actions: ["vouchers:redeem"] }]],
    ] as const) {
      const pred = await predecessor([read(["payments:invoice.read"]), AT_HR]);
      const code = await approvedExpansion(pred, [read(["payments:invoice.read"]), ISSUE_AT_HR]);
      if (remove) {
        containAt(pred.id, remove);
        // The effective set drops the approved entry naming no action whole.
        expect(as.kernel.effectiveAuthoritySet(as.kernel.get(pred.id) as MissionRecord).some((e) => e.resource === HR)).toBe(false);
      }
      const before = as.kernel.allMissions().length;
      const done = await poll(code);
      outcomes[label] = {
        status: done.status,
        error: done.error,
        expansion_status: done.expansion_status,
        created: as.kernel.allMissions().length - before,
        holdsIssue: done.successor?.authority_set.some((e) => e.resource === HR && (e.actions ?? []).includes("vouchers:issue")) ?? false,
      };
    }
    expect(outcomes).toEqual({
      "no containment": { status: 200, error: undefined, expansion_status: undefined, created: 1, holdsIssue: true },
      "contained for another action": { ...REFUSED, created: 0, holdsIssue: false },
    });
  });
});
