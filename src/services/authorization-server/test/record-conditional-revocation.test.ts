/**
 * @spec status#conditional-revocation (W2, D1422 3b, D1426), mission-base#management:
 * the Mission Record endpoint's strong entity tag on its JSON representation
 * and its `If-Match` precondition (RFC 9110, Sections 8.8.3, 13.1.1 and
 * 13.2.1).
 *
 * The JSON 200 carries a strong `ETag` over the committed state version and
 * the exact body bytes, so each disclosure view, an observed but uncommitted
 * expiry and a suspension then resumption each yield their own tag. The
 * signed Mission Status Response and every `DELETE` response carry none.
 *
 * `If-Match` is evaluated after the normal checks (401, 403, the uniform 404,
 * the 503 path). The selected representation for a `DELETE` is the one the
 * record policy's read authorization gives the same party (D1426): the
 * Mission's own client's `mission:read` view, whatever its `DELETE` token's
 * scopes; an operator, or a client without that grant, has none, so only `*`
 * passes for it. A false condition is 412 with no body, no tag, no change and
 * no event, even on an ended Mission. A matching tag revokes at the version
 * it was computed from, so any commit in between is 412, while an
 * unconditional `DELETE` that loses the race to expiry is still 204.
 *
 * Mixed authentication at the record route is refused before any lookup
 * (status.auth.mixed-authentication-refused).
 *
 * The Lifecycle endpoint refuses `operation=revoke` in this configuration
 * (status.lifecycle.revoke-operation-refused).
 *
 * The file runs on a controlled clock (D1091); expiry cases move it across
 * `expires_at`.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createHash } from "node:crypto";
import { createServer, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildAuthorizationServer, type BuiltAs, createChildMission, GateError } from "../src/index.js";
import type { MissionRecord } from "../src/kernel/types.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { lifecycleRequest, newLifecycleClient, type LifecycleTestClient } from "./lifecycle-endpoint.helper.js";

const CLIENT = "ap-agent";
/** A Mission's client the operator does not serve, for the uniform 404. */
const STRANGER = "subagent-invoice-extractor";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SIGNED = "application/mission-status-response+jwt";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const OPERATOR = { id: "stop", secret: crypto.randomUUID() };
const BOGUS = '"bogus-entity-tag"';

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
let lifecycleConsole: LifecycleTestClient;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  records = `${issuer}/missions`;
  lifecycleConsole = await newLifecycleClient("record-lifecycle-console");
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [OWN],
      operators: [{ ...OPERATOR, owners: [CLIENT] }],
    },
    testClients: [lifecycleConsole.metadata],
    lifecycleClientGrants: { [lifecycleConsole.clientId]: ["mission_lifecycle"] },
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

const operator = `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`;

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

/** The record DELETE, with `If-Match` only when given. */
async function del(authorization: string | undefined, id: string, ifMatch?: string): Promise<Answer> {
  const headers: Record<string, string> = {
    ...(authorization !== undefined ? { authorization } : {}),
    ...(ifMatch !== undefined ? { "if-match": ifMatch } : {}),
  };
  return answer(await fetch(`${records}/${encodeURIComponent(id)}`, { method: "DELETE", headers }));
}

/** The tag the test expects for a JSON body at a committed version, computed independently of the server. */
const expectedTag = (version: number, body: string): string =>
  `"${createHash("sha256").update(`${version}\0${body}`, "utf8").digest("base64url")}"`;

/** The lifecycle events the kernel recorded for a Mission, in commit order. */
function events(id: string): Array<{ state: string; version: number; termination?: { reason: string } }> {
  return (as.kernel.db.prepare("SELECT commit_json FROM lifecycle_events WHERE mission_id = ? ORDER BY seq").all(id) as Array<{ commit_json: string }>).map(
    (row) => JSON.parse(row.commit_json),
  );
}
const revokedEvents = (id: string) => events(id).filter((e) => e.state === "terminated" && e.termination?.reason === "revoked");

/** The stored record's lifecycle members, to show a refused request changed nothing. */
function stored(id: string) {
  const record = as.kernel.get(id);
  return { state: record?.state, version: record?.version, termination: record?.termination };
}

/** Assert a 412: no body, no tag, not stored by caches. */
function expectPreconditionFailed(res: Answer, label = ""): void {
  expect(res.status, `${label} ${res.text}`).toBe(412);
  expect(res.text, label).toBe("");
  expect(res.etag, label).toBeNull();
  expect(res.cacheControl, label).toBe("no-store");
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

describe("If-Match on the record DELETE: D1426's six states (@spec status#conditional-revocation, mission-base#management, D1426)", () => {
  /** A Mission in the row's state, the tag a read gave before any change, and the current one. */
  async function arrange(state: "active" | "ended", ifMatch: "absent" | "current" | "stale") {
    const record = mission();
    const read = await recordToken("mission:read");
    const first = (await get(read, record.id)).etag as string;
    if (state === "ended") as.kernel.transition(record.id, "revoke");
    // An active Mission goes stale by a suspension and resumption: active again, at a later version.
    if (state === "active" && ifMatch === "stale") {
      as.kernel.transition(record.id, "suspend");
      as.kernel.transition(record.id, "resume");
    }
    const current = (await get(read, record.id)).etag as string;
    const tag = ifMatch === "absent" ? undefined : ifMatch === "current" ? current : first;
    if (ifMatch === "stale") expect(tag).not.toBe(current);
    return { record, tag };
  }

  const ROWS: Array<["active" | "ended", "absent" | "current" | "stale", 204 | 412, "revoked" | "unchanged"]> = [
    ["active", "absent", 204, "revoked"],
    ["active", "current", 204, "revoked"],
    ["active", "stale", 412, "unchanged"],
    ["ended", "absent", 204, "unchanged"],
    ["ended", "current", 204, "unchanged"],
    ["ended", "stale", 412, "unchanged"],
  ];
  for (const [state, ifMatch, status, outcome] of ROWS) {
    it(`a${state === "active" ? "n active" : "n ended"} Mission, If-Match ${ifMatch}: ${status}, ${outcome}, no ETag on the response (@spec status#conditional-revocation, D1426)`, async () => {
      const { record, tag } = await arrange(state, ifMatch);
      const before = stored(record.id);
      const eventCount = events(record.id).length;
      const res = await del(await recordToken("mission:end"), record.id, tag);
      if (status === 412) expectPreconditionFailed(res);
      else {
        expect(res.status, res.text).toBe(204);
        expect(res.text).toBe("");
        expect(res.etag).toBeNull();
      }
      if (outcome === "revoked") {
        expect(stored(record.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" }, version: (before.version as number) + 1 });
        expect(events(record.id).length).toBe(eventCount + 1);
        expect(revokedEvents(record.id)).toHaveLength(1);
      } else {
        expect(stored(record.id)).toEqual(before);
        expect(events(record.id).length, "an unchanged row emitted an event").toBe(eventCount);
        expect(revokedEvents(record.id)).toHaveLength(state === "ended" ? 1 : 0);
      }
    });
  }
});

describe("If-Match on the record DELETE: the condition, its order and its atomicity (@spec status#conditional-revocation, W2, D1426)", () => {
  it("unconditional: a DELETE with no If-Match and no prior read ends the Mission, 204 (@spec mission-base#management, status#conditional-revocation)", async () => {
    const record = mission();
    const res = await del(await recordToken("mission:end"), record.id);
    expect(res.status).toBe(204);
    expect(res.etag).toBeNull();
    expect(stored(record.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    expect(revokedEvents(record.id)).toHaveLength(1);
  });

  it("stale-412: a commit between the read and the DELETE makes its tag stale: 412, the Mission stays suspended and no event is emitted (@spec status#conditional-revocation, W2)", async () => {
    const record = mission();
    const tag = (await get(await recordToken("mission:read"), record.id)).etag as string;
    as.kernel.transition(record.id, "suspend");
    const before = stored(record.id);
    const eventCount = events(record.id).length;
    expectPreconditionFailed(await del(await recordToken("mission:end"), record.id, tag));
    expect(stored(record.id)).toEqual(before);
    expect(before.state).toBe("suspended");
    expect(events(record.id).length).toBe(eventCount);
  });

  it("after-checks: 401, 403, the uniform 404 (exclusive control included) and the 503 path each precede the precondition, so a bogus tag changes none of them, and the Mission is unchanged (@spec status#conditional-revocation, RFC 9110 13.2.1)", async () => {
    const record = mission();
    const theirs = mission(3_600_000, STRANGER);
    const read = await recordToken("mission:read");
    const end = await recordToken("mission:end");
    const before = stored(record.id);
    // 401: no credential, and a Basic credential on a read.
    expect((await del(undefined, record.id, BOGUS)).status).toBe(401);
    expect((await get(operator, record.id, { "if-match": BOGUS })).status).toBe(401);
    // 403: a valid token without the method's scope.
    expect((await del(read, record.id, BOGUS)).status).toBe(403);
    expect((await get(end, record.id, { "if-match": BOGUS })).status).toBe(403);
    // 404: unknown, or another client's Mission, by token or by the operator.
    for (const id of ["unknown-mission", theirs.id]) {
      const byToken = await del(end, id, BOGUS);
      expect(byToken.status, id).toBe(404);
      expect(JSON.parse(byToken.text), id).toEqual({ error: "not_found" });
      expect((await del(operator, id, BOGUS)).status, id).toBe(404);
      expect((await get(read, id, { "if-match": BOGUS })).status, id).toBe(404);
    }
    // 404: the client's own Mission without the exclusive control a client-wide DELETE needs.
    await withPolicy({ exclusiveControl: false }, async () => {
      expect((await del(end, record.id, BOGUS)).status).toBe(404);
    });
    // 503: a record the endpoint cannot answer for.
    const observe = as.kernel.observedRecord.bind(as.kernel);
    const spy = vi.spyOn(as.kernel, "observedRecord").mockImplementationOnce((id) => {
      const seen = observe(id);
      return seen ? { ...seen, issuer: "https://elsewhere.example" } : seen;
    });
    try {
      expect((await del(end, record.id, BOGUS)).status).toBe(503);
    } finally {
      spy.mockRestore();
    }
    expect(stored(record.id)).toEqual(before);
    expect(stored(theirs.id).state).toBe("active");
  });

  it("strong-only: a weak form of the current tag, and values that do not parse, never match: 412 and unchanged; a well-formed list holding the current tag matches (@spec status#conditional-revocation, RFC 9110 13.1.1)", async () => {
    const record = mission();
    const end = await recordToken("mission:end");
    const tag = (await get(await recordToken("mission:read"), record.id)).etag as string;
    const before = stored(record.id);
    for (const value of [`W/${tag}`, tag.slice(1, -1), `${tag} x`, `"unterminated`, `*, ${tag}`, "", `${tag.slice(0, -1)}x"`]) {
      expectPreconditionFailed(await del(end, record.id, value), JSON.stringify(value));
    }
    expect(stored(record.id)).toEqual(before);
    expect(events(record.id).filter((e) => e.state === "terminated")).toHaveLength(0);
    const res = await del(end, record.id, `"a,b", W/${tag},${tag} , "other"`);
    expect(res.status, res.text).toBe(204);
    expect(stored(record.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("wildcard: If-Match * revokes a Mission that exists, for the client and for the operator (@spec status#conditional-revocation, RFC 9110 13.1.1)", async () => {
    const own = mission();
    const res = await del(await recordToken("mission:end"), own.id, "*");
    expect(res.status, res.text).toBe(204);
    expect(stored(own.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    const other = mission();
    expect((await del(operator, other.id, "*")).status).toBe(204);
    expect(revokedEvents(other.id)).toHaveLength(1);
  });

  it("own-view: the client's tag from its own read view conditions its DELETE under an end-only token; the operator, which has no read authorization, gets 412 with that same tag and 204 with *; no 204 or 412 carries an ETag (@spec status#conditional-revocation, D1426)", async () => {
    const read = await recordToken("mission:read");
    const end = await recordToken("mission:end");
    const record = mission();
    const tag = (await get(read, record.id)).etag as string;
    const before = stored(record.id);
    const eventCount = events(record.id).length;
    expectPreconditionFailed(await del(operator, record.id, tag), "operator");
    expect(stored(record.id)).toEqual(before);
    expect(events(record.id).length).toBe(eventCount);
    const wildcard = await del(operator, record.id, "*");
    expect(wildcard.status).toBe(204);
    expect(wildcard.etag).toBeNull();
    expect(revokedEvents(record.id)).toHaveLength(1);
    // The Mission's client, under a token that carries mission:end alone.
    const next = mission();
    const nextTag = (await get(read, next.id)).etag as string;
    const ended = await del(end, next.id, nextTag);
    expect(ended.status, ended.text).toBe(204);
    expect(ended.etag).toBeNull();
    expect(stored(next.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("own-view: the selected representation follows the policy's read view at the DELETE: a tag of a view the client no longer reads gets 412, its current view's tag revokes, and without mission:read in the policy no tag matches and only * passes (@spec status#conditional-revocation, D1426)", async () => {
    const read = await recordToken("mission:read");
    const end = await recordToken("mission:end");
    const record = mission();
    const full = (await get(read, record.id)).etag as string;
    await withPolicy({ approvedAuthority: false }, async () => {
      const baseline = await get(read, record.id);
      expect(baseline.etag).not.toBe(full);
      const eventCount = events(record.id).length;
      expectPreconditionFailed(await del(end, record.id, full), "a tag of the withdrawn view");
      expect(stored(record.id).state).toBe("active");
      expect(events(record.id).length).toBe(eventCount);
      expect((await del(end, record.id, baseline.etag as string)).status).toBe(204);
    });
    expect(revokedEvents(record.id)).toHaveLength(1);
    const unread = mission();
    const tag = (await get(read, unread.id)).etag as string;
    await withPolicy({ scopes: ["mission:end"] }, async () => {
      expectPreconditionFailed(await del(end, unread.id, tag), "no read authorization");
      expect(stored(unread.id).state).toBe("active");
      expect((await del(end, unread.id, "*")).status).toBe(204);
    });
    expect(revokedEvents(unread.id)).toHaveLength(1);
  });

  it("atomic: a commit injected between the comparison and the transition makes the matched DELETE 412, and the Mission stays suspended, not terminated (@spec status#conditional-revocation, W2)", async () => {
    const record = mission();
    const end = await recordToken("mission:end");
    const tag = (await get(await recordToken("mission:read"), record.id)).etag as string;
    const observe = as.kernel.observedRecord.bind(as.kernel);
    const spy = vi.spyOn(as.kernel, "observedRecord").mockImplementationOnce((id) => {
      const seen = observe(id);
      as.kernel.transition(id, "suspend");
      return seen;
    });
    try {
      expectPreconditionFailed(await del(end, record.id, tag));
    } finally {
      spy.mockRestore();
    }
    expect(stored(record.id).state).toBe("suspended");
    expect(events(record.id).filter((e) => e.state === "terminated")).toHaveLength(0);
  });

  it("atomic-expiry: the clock crossing expires_at between the comparison and the commit makes a matched DELETE 412, and an unconditional one 204; either way the Mission ends expired, never revoked (@spec status#conditional-revocation, mission-base#management, W2)", async () => {
    const end = await recordToken("mission:end");
    const read = await recordToken("mission:read");
    const crossExpiry = () => {
      const observe = as.kernel.observedRecord.bind(as.kernel);
      return vi.spyOn(as.kernel, "observedRecord").mockImplementationOnce((id) => {
        const seen = observe(id);
        controlledClock.advance(120_000);
        return seen;
      });
    };
    const conditional = mission(60_000);
    const tag = (await get(read, conditional.id)).etag as string;
    let spy = crossExpiry();
    try {
      expectPreconditionFailed(await del(end, conditional.id, tag), "conditional");
    } finally {
      spy.mockRestore();
    }
    // D1484 item 9: expiry wins with its original instant, not the DELETE's.
    expect(stored(conditional.id)).toMatchObject({ state: "terminated", termination: { reason: "expired", terminated_at: conditional.expires_at } });
    expect(revokedEvents(conditional.id)).toHaveLength(0);
    // Created after the first crossing, so it is active when the DELETE observes it.
    const unconditional = mission(60_000);
    spy = crossExpiry();
    try {
      const res = await del(await recordToken("mission:end"), unconditional.id);
      expect(res.status, `unconditional ${res.text}`).toBe(204);
      expect(res.etag).toBeNull();
    } finally {
      spy.mockRestore();
    }
    // D1484 item 9: expiry wins with its original instant, not the DELETE's.
    expect(stored(unconditional.id)).toMatchObject({ state: "terminated", termination: { reason: "expired", terminated_at: unconditional.expires_at } });
    expect(revokedEvents(unconditional.id)).toHaveLength(0);
  });

  it("several conditional DELETEs carrying the same tag: exactly one 204, the rest 412, and one termination recorded (@spec status#conditional-revocation, W2)", async () => {
    const record = mission();
    const end = await recordToken("mission:end");
    const tag = (await get(await recordToken("mission:read"), record.id)).etag as string;
    const answers = await Promise.all([1, 2, 3].map(() => del(end, record.id, tag)));
    expect(answers.map((a) => a.status).sort()).toEqual([204, 412, 412]);
    expect(revokedEvents(record.id)).toHaveLength(1);
  });
});

describe("If-Match on the record GET (@spec status#conditional-revocation, RFC 9110 13.1.1)", () => {
  it("a JSON GET with its current tag is 200, with a stale one 412; a signed GET, which has no tag, is 412 for a listed tag and 200 for * (@spec status#conditional-revocation, RFC 9110 13.1.1)", async () => {
    const record = mission();
    const read = await recordToken("mission:read");
    const first = await get(read, record.id);
    const current = await get(read, record.id, { "if-match": first.etag as string });
    expect(current.status).toBe(200);
    expect(current.text).toBe(first.text);
    expect(current.etag).toBe(first.etag);
    as.kernel.transition(record.id, "suspend");
    expectPreconditionFailed(await get(read, record.id, { "if-match": first.etag as string }), "stale JSON");
    const fresh = (await get(read, record.id)).etag as string;
    expectPreconditionFailed(await get(read, record.id, { accept: SIGNED, "mission-nonce": crypto.randomUUID(), "if-match": fresh }), "signed, listed");
    const wildcard = await get(read, record.id, { accept: SIGNED, "mission-nonce": crypto.randomUUID(), "if-match": "*" });
    expect(wildcard.status, wildcard.text).toBe(200);
    expect(wildcard.contentType).toContain(SIGNED);
    expect(wildcard.etag).toBeNull();
  });
});

/** A GET carrying each value as its own Authorization field line. */
function getWithFieldLines(url: string, authorization: string[], headers: Record<string, string>): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const req = request(url, { method: "GET", headers: { ...headers, authorization } }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        text += chunk;
      });
      res.on("end", () => resolve({ status: res.statusCode as number, text }));
    });
    req.on("error", reject);
    req.end();
  });
}

describe("mixed authentication at the Mission Record endpoint (@spec status#mission-status-authentication, mission-base#management)", () => {
  it("refuses a signed GET carrying an access token and the operator's client authentication, in one Authorization field or two, with invalid_request before any token or Mission is looked up, alike for a known and an unknown Mission; a DELETE carrying both changes nothing (@spec status#mission-status-authentication, mission-base#management)", async () => {
    const read = await recordToken("mission:read");
    const end = await recordToken("mission:end");
    const record = mission();
    const before = stored(record.id);
    const lookups = vi.spyOn(as.provider.ClientCredentials, "find");
    const observed = vi.spyOn(as.kernel, "observedRecord");
    try {
      for (const id of [record.id, "unknown-mission"]) {
        const nonce = crypto.randomUUID();
        const signed = { accept: SIGNED, "mission-nonce": nonce };
        const joined = await get(`${read}, ${operator}`, id, signed);
        expect(joined.status, `${id} ${joined.text}`).toBe(400);
        expect(JSON.parse(joined.text)).toEqual({ error: "invalid_request", error_description: expect.any(String), nonce });
        const lines = await getWithFieldLines(`${records}/${id}`, [read, operator], signed);
        expect(lines.status, `${id} ${lines.text}`).toBe(400);
        expect(JSON.parse(lines.text)).toEqual({ error: "invalid_request", error_description: expect.any(String), nonce });
        const json = await getWithFieldLines(`${records}/${id}`, [operator, read], {});
        expect(json.status, `${id} ${json.text}`).toBe(400);
        expect(JSON.parse(json.text)).toEqual({ error: "invalid_request" });
        const ended = await del(`${end}, ${operator}`, id);
        expect(ended.status, id).toBe(400);
        expect(JSON.parse(ended.text)).toEqual({ error: "invalid_request" });
      }
      expect(lookups, "a token was looked up").not.toHaveBeenCalled();
      expect(observed, "a Mission was looked up").not.toHaveBeenCalled();
    } finally {
      lookups.mockRestore();
      observed.mockRestore();
    }
    expect(stored(record.id)).toEqual(before);
    // Each credential alone is accepted.
    expect((await get(read, record.id, { accept: SIGNED, "mission-nonce": crypto.randomUUID() })).status).toBe(200);
  });
});

describe("the Lifecycle endpoint in the Mission Record configuration (@spec status#mission-lifecycle-endpoint)", () => {
  it("refuses operation=revoke with invalid_request and leaves the Mission unchanged, on the advertised endpoint from a client its suspend serves (@spec status#lifecycle-operations, status#mission-lifecycle-endpoint)", async () => {
    const record = mission();
    const before = stored(record.id);
    const eventCount = events(record.id).length;
    const refused = await lifecycleRequest(issuer, lifecycleConsole, { mission_id: record.id, operation: "revoke", nonce: crypto.randomUUID() });
    expect(refused.status, refused.text).toBe(400);
    expect(refused.json).toMatchObject({ error: "invalid_request" });
    expect(stored(record.id)).toEqual(before);
    expect(events(record.id).length).toBe(eventCount);
    // The same client is authorized for the operations the endpoint serves.
    const suspended = await lifecycleRequest(issuer, lifecycleConsole, { mission_id: record.id, operation: "suspend", nonce: crypto.randomUUID() });
    expect(suspended.status, suspended.text).toBe(200);
    expect(stored(record.id).state).toBe("suspended");
  });
});

describe("the JSON read of a Mission whose lifecycle cannot be read (@spec mission-base#record, mission-base#gating, D1488 item 2)", () => {
  const setLifecycle = (id: string, state: string, termination: string | null) =>
    as.kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, id);
  const lifecycleRow = (id: string) => as.kernel.db.prepare("SELECT state, termination_json, version FROM missions WHERE id = ?").get(id);
  const childOf = (parentId: string, sub: string): MissionRecord => {
    const parent = as.kernel.get(parentId) as MissionRecord;
    return createChildMission(as.kernel, {
      parentId,
      intent: { goal: "Read Q3 invoices", target_resources: [RESOURCE], expires_at: parent.expires_at },
      proposedAuthority: parent.authority_set,
      childActor: { sub, sub_profile: "ai_agent" },
    }).child;
  };
  const expectUnavailable = (res: Answer, label: string): void => {
    expect(res.status, `${label} ${res.text}`).toBe(503);
    expect(JSON.parse(res.text), label).toEqual(expect.objectContaining({ error: "unavailable" }));
    expect(res.etag, label).toBeNull();
    expect(res.text, label).not.toContain("terminated");
  };

  it("answers 503 unavailable with no tag after authorization, for the Mission's own unreadable lifecycle and for a Mission under an unreadable parent, writing nothing; another client's Mission stays the unknown-identifier 404; once the state reads again the read is 200 with its tag", async () => {
    const read = await recordToken("mission:read");
    const ownCorrupt = mission();
    const ownMalformed = mission();
    const theirs = mission(3_600_000, STRANGER);
    // The client's own Mission under another client's parent: the reference
    // policy admits no client of this file as a child actor, so the lineage a
    // real child of that parent carries is written onto the client's Mission.
    const parent = mission(3_600_000, STRANGER);
    const lineage = as.kernel.db.prepare("SELECT parent_id, parent_json FROM missions WHERE id = ?").get(childOf(parent.id, STRANGER).id) as Json;
    const child = mission();
    as.kernel.db.prepare("UPDATE missions SET parent_id = ?, parent_json = ? WHERE id = ?").run(lineage.parent_id, lineage.parent_json, child.id);
    expect(as.kernel.get(child.id)?.parent?.id).toBe(parent.id);
    setLifecycle(ownCorrupt.id, "corrupt", null);
    setLifecycle(ownMalformed.id, "terminated", "{not json");
    setLifecycle(theirs.id, "corrupt", null);
    setLifecycle(parent.id, "corrupt", null);
    const ids = [ownCorrupt.id, ownMalformed.id, theirs.id, parent.id, child.id];
    const rows = ids.map(lifecycleRow);
    const before = events(child.id).length;
    try {
      for (const [label, id] of [
        ["its own unrecognized state", ownCorrupt.id],
        ["its own unreadable termination", ownMalformed.id],
        ["an unreadable parent", child.id],
      ] as const) {
        expectUnavailable(await get(read, id), label);
        expectUnavailable(await get(read, id, { "if-match": "*" }), `${label}, If-Match *`);
      }
      const refused = await get(read, theirs.id);
      const unknown = await get(read, "unknown-mission");
      expect(refused.status, refused.text).toBe(404);
      expect([refused.status, refused.text]).toEqual([unknown.status, unknown.text]);
      expect(ids.map(lifecycleRow)).toEqual(rows);
      expect(events(child.id)).toHaveLength(before);
    } finally {
      setLifecycle(ownCorrupt.id, "active", null);
      setLifecycle(ownMalformed.id, "active", null);
      setLifecycle(parent.id, "active", null);
    }
    for (const id of [ownCorrupt.id, ownMalformed.id, child.id]) {
      const res = await get(read, id);
      expect(res.status, res.text).toBe(200);
      expect(JSON.parse(res.text), id).toMatchObject({ id, state: "active" });
      expect(res.etag, id).toBe(expectedTag(stored(id).version as number, res.text));
    }
  });

  it("reads a recorded termination whose reason this AS does not recognize as recorded: an unfamiliar reason is an established ending, not an unreadable lifecycle", async () => {
    const m = mission();
    const recorded = { reason: "withdrawn_by_sponsor", terminated_at: new Date(Date.now()).toISOString() };
    setLifecycle(m.id, "terminated", JSON.stringify(recorded));
    const res = await get(await recordToken("mission:read"), m.id);
    expect(res.status, res.text).toBe(200);
    expect(JSON.parse(res.text)).toMatchObject({ state: "terminated", termination: { reason: "withdrawn_by_sponsor" } });
  });
});

describe("the parent's revocation past an unreadable descendant (@spec mission-base#management, child-delegation#cascade, mission-base#gating, D1488)", () => {
  const setLifecycle = (id: string, state: string, termination: string | null) =>
    as.kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, id);
  const lifecycleRow = (id: string) => as.kernel.db.prepare("SELECT state, termination_json, version FROM missions WHERE id = ?").get(id);
  const childOf = (parentId: string, sub: string): MissionRecord => {
    const parent = as.kernel.get(parentId) as MissionRecord;
    return createChildMission(as.kernel, {
      parentId,
      intent: { goal: "Read Q3 invoices", target_resources: [RESOURCE], expires_at: parent.expires_at },
      proposedAuthority: parent.authority_set,
      childActor: { sub, sub_profile: "ai_agent" },
    }).child;
  };
  const refusal = (fn: () => unknown): string => {
    try {
      fn();
    } catch (e) {
      expect(e).toBeInstanceOf(GateError);
      return (e as GateError).reason;
    }
    throw new Error("expected a gate refusal");
  };

  it("the operator's DELETE of the parent is 204 and ends it revoked with every readable descendant parent_terminated; an unreadable child, an unreadable grandchild and a grandchild under the unreadable child are not written and no gate admits them; once they read again each reads parent_terminated", async () => {
    const parent = mission();
    const readable = childOf(parent.id, STRANGER);
    const damagedGrandchild = childOf(readable.id, STRANGER);
    const damagedChild = childOf(parent.id, STRANGER);
    const under = childOf(damagedChild.id, STRANGER);
    setLifecycle(damagedChild.id, "corrupt", null);
    setLifecycle(damagedGrandchild.id, "terminated", "{not json");
    const untouched = [damagedChild.id, damagedGrandchild.id, under.id];
    const rows = untouched.map(lifecycleRow);
    expect(lifecycleRow(under.id)).toMatchObject({ state: "active", termination_json: null });

    const res = await del(operator, parent.id);
    expect(res.status, res.text).toBe(204);
    expect(stored(parent.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    expect(revokedEvents(parent.id)).toHaveLength(1);
    expect(stored(readable.id)).toMatchObject({
      state: "terminated",
      termination: { reason: "parent_terminated", parent: parent.id, origin: parent.id, origin_reason: "revoked" },
    });
    // Nothing is written for a row the cascade cannot read, or for one under it.
    expect(untouched.map(lifecycleRow)).toEqual(rows);
    for (const id of untouched) {
      expect(refusal(() => as.kernel.gateActive(id)), id).toBe("mission_not_active");
      expect(refusal(() => as.kernel.gateDerivation(id)), id).toBe("mission_not_active");
      expect(as.kernel.observedRecord(id)?.termination, id).toEqual({ reason: "unknown" });
    }
    expect(untouched.map(lifecycleRow)).toEqual(rows);

    // Repaired to the state they held before the damage, each reads parent_terminated, never active.
    setLifecycle(damagedChild.id, "active", null);
    setLifecycle(damagedGrandchild.id, "active", null);
    for (const [id, from] of [
      [damagedChild.id, parent.id],
      [damagedGrandchild.id, readable.id],
      [under.id, damagedChild.id],
    ] as const) {
      expect(as.kernel.observedRecord(id), id).toMatchObject({
        state: "terminated",
        termination: { reason: "parent_terminated", parent: from, origin: parent.id, origin_reason: "revoked" },
      });
      expect(refusal(() => as.kernel.gateActive(id)), id).toBe("mission_not_active");
      expect(refusal(() => as.kernel.gateDerivation(id)), id).toBe("mission_not_active");
    }
  });
});
