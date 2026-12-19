/**
 * @spec status#conditional-revocation (W2, D1422 3b):
 * the Mission Record endpoint's strong entity tag on its JSON representation
 * (RFC 9110, Sections 8.8.1 and 8.8.3).
 *
 * The JSON 200 carries a strong `ETag` over the committed state version and
 * the exact body bytes, so each disclosure view, an observed but uncommitted
 * expiry and a suspension then resumption each yield their own tag. The
 * signed Mission Status Response and every `DELETE` response carry none.
 *
 * The file runs on a controlled clock (D1091); the observed-expiry case moves it
 * across `expires_at`.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import type { MissionRecord } from "../src/kernel/types.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const CLIENT = "ap-agent";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SIGNED = "application/mission-status-response+jwt";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const OPERATOR = { id: "stop", secret: crypto.randomUUID() };

/**
 * The record policy's grant for the Mission's own client, read at each
 * request, so a test changes it in place: its read view, its `mission:read`
 * and its exclusive control.
 */
const OWN: {
  id: string;
  scopes: ("mission:read" | "mission:end")[];
  approvedAuthority?: boolean;
  approvalEvent?: boolean;
  exclusiveControl?: boolean;
} = { id: CLIENT, scopes: ["mission:read", "mission:end"], approvedAuthority: true, exclusiveControl: true };

type Json = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
let issuer = "";
let records = "";
let agentKey: CryptoKey;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  records = `${issuer}/missions`;
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [OWN],
      operators: [{ ...OPERATOR, owners: [CLIENT] }],
    },
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
  });
  server.on("request", as.provider.callback());
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

/** The client's endpoint token with exactly this scope, by the client credentials grant. */
async function recordToken(scope: string): Promise<string> {
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials", resource: records, scope, client_assertion: assertion, client_assertion_type: JWT_BEARER }),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body.scope).toBe(scope);
  return `Bearer ${String(body.access_token)}`;
}

/** A Mission of `client`, created in the kernel store, expiring `lifetimeMs` from now. */
function mission(lifetimeMs = 3_600_000, client = CLIENT): MissionRecord {
  return as.kernel.approve({
    intent: {
      goal: "Reconcile Q3 invoices",
      target_resources: [RESOURCE],
      expires_at: new Date(Date.now() + lifetimeMs).toISOString().replace(/\.\d{3}Z$/, "Z"),
    },
    subject: { iss: issuer, sub: "alice" },
    approver: { iss: issuer, sub: "bob" },
    clientId: client,
    approvalEventId: `apev_${crypto.randomUUID()}`,
  });
}

interface Answer {
  status: number;
  text: string;
  etag: string | null;
  cacheControl: string | null;
  contentType: string | null;
}

async function answer(res: Response): Promise<Answer> {
  return {
    status: res.status,
    text: await res.text(),
    etag: res.headers.get("etag"),
    cacheControl: res.headers.get("cache-control"),
    contentType: res.headers.get("content-type"),
  };
}

/** The record GET, JSON unless the headers ask for the signed type. */
async function get(authorization: string, id: string, headers: Record<string, string> = {}): Promise<Answer> {
  return answer(await fetch(`${records}/${encodeURIComponent(id)}`, { headers: { authorization, ...headers } }));
}

/** The tag the test expects for a JSON body at a committed version, computed independently of the server. */
const expectedTag = (version: number, body: string): string =>
  `"${createHash("sha256").update(`${version}\0${body}`, "utf8").digest("base64url")}"`;

/** The stored record's lifecycle members, to show a refused request changed nothing. */
function stored(id: string) {
  const record = as.kernel.get(id);
  return { state: record?.state, version: record?.version, termination: record?.termination };
}

/** Run `fn` with the own client's policy changed, then restore it. */
async function withPolicy(change: Partial<typeof OWN>, fn: () => Promise<void>): Promise<void> {
  const saved = { ...OWN, scopes: [...OWN.scopes] };
  Object.assign(OWN, change);
  try {
    await fn();
  } finally {
    Object.assign(OWN, saved);
    if (!("approvalEvent" in saved)) delete OWN.approvalEvent;
  }
}

describe("the JSON record representation carries a strong entity tag (@spec status#conditional-revocation, W2, D1422)", () => {
  it("etag-json: a JSON 200 carries a strong ETag over the committed version and the exact body bytes, and each disclosure view of the same Mission at the same version has its own tag (@spec status#conditional-revocation, W2)", async () => {
    const record = mission();
    const read = await recordToken("mission:read");
    const tags = new Set<string>();
    for (const view of [
      { approvedAuthority: false, approvalEvent: false },
      { approvedAuthority: true, approvalEvent: false },
      { approvedAuthority: false, approvalEvent: true },
      { approvedAuthority: true, approvalEvent: true },
    ]) {
      await withPolicy(view, async () => {
        const res = await get(read, record.id);
        const label = JSON.stringify(view);
        expect(res.status, label).toBe(200);
        expect(res.contentType, label).toContain("application/json");
        expect(res.etag, label).toMatch(/^"[A-Za-z0-9_-]{43}"$/);
        expect(res.etag, label).toBe(expectedTag(stored(record.id).version as number, res.text));
        const body = JSON.parse(res.text) as Json;
        expect("authority_set" in body, label).toBe(view.approvedAuthority);
        expect("approval_event_id" in body, label).toBe(view.approvalEvent);
        tags.add(res.etag as string);
      });
    }
    expect(tags.size, "two views shared a tag").toBe(4);
  });

  it("etag-version: a suspension then resumption leaves the body bytes equal and changes the tag, since the version advanced (@spec status#conditional-revocation, W2)", async () => {
    const record = mission();
    const read = await recordToken("mission:read");
    const before = await get(read, record.id);
    const version = stored(record.id).version as number;
    as.kernel.transition(record.id, "suspend");
    as.kernel.transition(record.id, "resume");
    const after = await get(read, record.id);
    expect(after.status).toBe(200);
    expect(after.text, "the A-B-A sequence left the representation data unchanged").toBe(before.text);
    expect(stored(record.id).version).toBe(version + 2);
    expect(after.etag).not.toBe(before.etag);
    expect(after.etag).toBe(expectedTag(version + 2, after.text));
  });

  it("etag-observed-expiry: an expiry observed but not committed changes the tag, while the stored state and version do not move (@spec status#conditional-revocation, W2)", async () => {
    const record = mission(60_000);
    const before = await get(await recordToken("mission:read"), record.id);
    expect(JSON.parse(before.text)).toMatchObject({ state: "active" });
    const committed = stored(record.id);
    controlledClock.advance(120_000);
    const after = await get(await recordToken("mission:read"), record.id);
    expect(after.status).toBe(200);
    expect(JSON.parse(after.text)).toMatchObject({ state: "terminated", termination: { reason: "expired" } });
    expect(stored(record.id), "the read committed the expiry").toEqual(committed);
    expect(after.etag).not.toBe(before.etag);
    expect(after.etag).toBe(expectedTag(committed.version as number, after.text));
  });

  it("no-etag-signed: the signed Mission Status Response carries no ETag, while the JSON read of the same Mission does (@spec status#conditional-revocation, W2)", async () => {
    const record = mission();
    const read = await recordToken("mission:read");
    const json = await get(read, record.id);
    expect(json.etag).not.toBeNull();
    const signed = await get(read, record.id, { accept: SIGNED, "mission-nonce": crypto.randomUUID() });
    expect(signed.status, signed.text).toBe(200);
    expect(signed.contentType).toContain(SIGNED);
    expect(signed.etag).toBeNull();
  });
});
