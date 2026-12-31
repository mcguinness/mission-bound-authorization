/**
 * @spec status#mission-status-authentication, mission-base#management (D1466,
 * D1468): the development Lifecycle route and the shipped development
 * principal (`svc:console`, under the published `dev-service-token`).
 *
 * A deployment with the record policy does not serve the development route,
 * whatever service tokens it registers: every caller, a registered development
 * token included, gets the answer a path never served gets, and nothing the
 * kernel stores changes. The advertised Lifecycle endpoint stays the Lifecycle
 * surface and the record `DELETE` the revocation. Without the record policy
 * the route is served for development, under the shipped principal by default.
 *
 * The shipped principal is loaded only where the deployment sets no record
 * policy, so under it the published token authenticates at no service-token
 * route unless the deployment registers it explicitly.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { randomUUID } from "node:crypto";
import { DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { afterAll, describe, expect, it, vi } from "vitest";
import { LIFECYCLE_ENDPOINT_PATH } from "../src/adapters/lifecycle-endpoint.js";
import { DEFAULT_SERVICE_TOKEN_PRINCIPALS, MISSION_LIFECYCLE_SCOPE, type MissionRecord } from "../src/index.js";
import { AUDIENCE, type Json, type SwitchedAs, startAs } from "./capability-switch.helper.js";
import { lifecycleRequest, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

afterAll(() => controlledClock.restore());

const OPERATOR = { id: "record-operator", secret: randomUUID() };
const RECORDS: Parameters<typeof startAs>[1] = {
  missionRecords: {
    clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
    operators: [{ ...OPERATOR, owners: ["ap-agent"] }],
  },
};

/** An active Mission of `ap-agent`, approved in the kernel store. */
function mission(h: SwitchedAs): MissionRecord {
  return h.as.kernel.approve({
    intent: {
      goal: "Read the quarterly reports",
      target_resources: [AUDIENCE],
      expires_at: new Date(Date.now() + 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    },
    subject: { iss: h.issuer, sub: "alice" },
    approver: { iss: h.issuer, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-dev-principal-${randomUUID()}`,
  });
}

interface Answer {
  status: number;
  contentType: string;
  text: string;
}

/** A JSON POST to `path` with the given service token, or none. */
async function post(h: SwitchedAs, path: string, token: string | undefined, members: Json): Promise<Answer> {
  const res = await fetch(`${h.issuer}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token !== undefined ? { "x-service-token": token } : {}) },
    body: JSON.stringify(members),
  });
  return { status: res.status, contentType: res.headers.get("content-type") ?? "", text: await res.text() };
}

/** Every row of every table in the kernel store: Mission state and version, schedules, evidence and retained responses. */
function kernelStore(h: SwitchedAs): Record<string, unknown[]> {
  const tables = h.as.kernel.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as Array<{ name: string }>;
  return Object.fromEntries(tables.map(({ name }) => [name, h.as.kernel.db.prepare(`SELECT * FROM "${name}"`).all()]));
}

describe("the development Lifecycle route and the record policy (@spec status#mission-status-authentication, mission-base#management, D1468)", () => {
  it("under the record policy the development route is not served: with no token, an unknown token or a registered development token, suspend (with a schedule), resume, complete, contain and discharge are answered as at a path never served, and nothing in the kernel store changes; the registered Lifecycle client's operations at the advertised endpoint succeed and the operator's record DELETE revokes", async () => {
    const lifecycleConsole = await newLifecycleClient("dev-principal-console");
    const h = await startAs(["lifecycle-extended", "containment", "discharge"], {
      ...RECORDS,
      // The published development token, registered explicitly with the
      // shipped principal's grants.
      serviceTokenPrincipals: { ...DEFAULT_SERVICE_TOKEN_PRINCIPALS },
      testClients: [lifecycleConsole.metadata],
      lifecycleClientGrants: { [lifecycleConsole.clientId]: [MISSION_LIFECYCLE_SCOPE] },
    });
    try {
      const active = mission(h);
      const suspended = mission(h);
      const suspend = await lifecycleRequest(h.issuer, lifecycleConsole, {
        mission_id: suspended.id,
        operation: "suspend",
        nonce: randomUUID(),
      });
      expect(suspend.status, suspend.text).toBe(200);
      const attempts: Array<[string, Json]> = [
        [active.id, { operation: "suspend", suspend_until: new Date(Date.now() + 600_000).toISOString(), on_expiry: "resume" }],
        [suspended.id, { operation: "resume" }],
        [active.id, { operation: "complete", reason: "work done" }],
        [
          active.id,
          {
            operation: "contain",
            event: { type: "tainted_read", source: "https://siem.example/detections", observed_at: new Date().toISOString(), event_id: "dev-contain" },
            remove: [{ resource: AUDIENCE, actions: ["reports:report.read"] }],
          },
        ],
        [active.id, { operation: "discharge", entry_digest: "entry", condition_digest: "condition", event_id: "dev-discharge", event_type: "approval" }],
      ];
      const before = kernelStore(h);
      for (const token of [undefined, "not-a-registered-token", DEV_SERVICE_TOKEN]) {
        for (const [id, members] of attempts) {
          const label = `${String(members.operation)} with ${token ?? "no token"}`;
          const body = { ...members, nonce: randomUUID() };
          const route = await post(h, `/missions/${encodeURIComponent(id)}/lifecycle`, token, body);
          const neverServed = await post(h, `/missions/${encodeURIComponent(id)}/never-served`, token, body);
          expect(route.status, label).toBe(404);
          expect(route, label).toEqual(neverServed);
        }
      }
      expect(kernelStore(h)).toEqual(before);
      expect(h.as.kernel.get(active.id)?.state).toBe("active");
      expect(h.as.kernel.get(suspended.id)?.state).toBe("suspended");

      // The advertised endpoint is the Lifecycle surface: the registered
      // client resumes and completes; the published token there is no client
      // authentication.
      const resumed = await lifecycleRequest(h.issuer, lifecycleConsole, { mission_id: suspended.id, operation: "resume", nonce: randomUUID() });
      expect(resumed.status, resumed.text).toBe(200);
      expect(h.as.kernel.get(suspended.id)?.state).toBe("active");
      // The store comparison above sees an operation that takes effect.
      expect(kernelStore(h)).not.toEqual(before);
      const completed = await lifecycleRequest(h.issuer, lifecycleConsole, { mission_id: suspended.id, operation: "complete", nonce: randomUUID() });
      expect(completed.status, completed.text).toBe(200);
      expect(h.as.kernel.get(suspended.id)).toMatchObject({ state: "terminated", termination: { reason: "completed" } });
      const unchanged = structuredClone(h.as.kernel.get(active.id));
      const advertised = await fetch(`${h.issuer}${LIFECYCLE_ENDPOINT_PATH}`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", "x-service-token": DEV_SERVICE_TOKEN },
        body: new URLSearchParams({ mission_id: active.id, operation: "complete", nonce: randomUUID() }).toString(),
      });
      expect(advertised.status).toBe(400);
      expect(((await advertised.json()) as Json).error).toBe("invalid_client");
      expect(h.as.kernel.get(active.id)).toEqual(unchanged);

      // The record DELETE is the revocation.
      const revoked = await fetch(`${h.issuer}/missions/${encodeURIComponent(active.id)}`, {
        method: "DELETE",
        headers: { authorization: `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`, "if-match": "*" },
      });
      expect(revoked.status).toBe(204);
      expect(h.as.kernel.get(active.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    } finally {
      await h.close();
    }
  });

  it("without the record policy the development route is served and the shipped principal, the default there, suspends", async () => {
    const h = await startAs(["lifecycle-extended"], {});
    try {
      const m = mission(h);
      const answered = await post(h, `/missions/${encodeURIComponent(m.id)}/lifecycle`, DEV_SERVICE_TOKEN, { operation: "suspend", nonce: randomUUID() });
      expect(answered.status, answered.text).toBe(200);
      expect(h.as.kernel.get(m.id)?.state).toBe("suspended");
    } finally {
      await h.close();
    }
  });

  it("without the record policy a transition on the development route records the authenticated service principal as its acting party, as a service principal (@spec status#lifecycle-authorization, D1478 K5)", async () => {
    const h = await startAs(["lifecycle-extended"], {});
    try {
      const m = mission(h);
      const answered = await post(h, `/missions/${encodeURIComponent(m.id)}/lifecycle`, DEV_SERVICE_TOKEN, { operation: "suspend", nonce: randomUUID() });
      expect(answered.status, answered.text).toBe(200);
      expect(h.as.kernel.transitionAttributions(m.id)).toMatchObject([
        { version: m.version + 1, operation: "suspend", cause: "request", actingParty: { id: "svc:console", kind: "service-principal" } },
      ]);
    } finally {
      await h.close();
    }
  });

  it("under the record policy the published development token authenticates at no service-token route unless the deployment registers it: the template plane refuses it 401 unauthorized, and authenticates it without the record policy or under an explicit registration", async () => {
    const cases: Array<[string, Parameters<typeof startAs>[1], number]> = [
      ["the record policy, by default", { ...RECORDS }, 401],
      ["without the record policy, by default", {}, 501],
      ["the record policy, the principal registered explicitly", { ...RECORDS, serviceTokenPrincipals: { ...DEFAULT_SERVICE_TOKEN_PRINCIPALS } }, 501],
    ];
    for (const [label, opts, status] of cases) {
      // The template plane is not enabled here, so an authenticated caller is
      // answered 501 and an unauthenticated one 401.
      const h = await startAs(["lifecycle-extended"], opts);
      try {
        const answered = await post(h, "/templates", DEV_SERVICE_TOKEN, {});
        expect(answered.status, `${label}: ${answered.text}`).toBe(status);
        if (status === 401) expect(JSON.parse(answered.text), label).toEqual({ error: "unauthorized" });
      } finally {
        await h.close();
      }
    }
  });
});
