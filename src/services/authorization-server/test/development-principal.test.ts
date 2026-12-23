/**
 * @spec status#mission-status-authentication, mission-base#management (D1466):
 * the shipped development principal (`svc:console`, under the published
 * `dev-service-token`) is loaded only where the deployment sets no record
 * policy. Under the record policy the published token authenticates nothing:
 * each state-changing Lifecycle operation at the development route is refused
 * 401 and leaves the Mission unchanged, and at the advertised Lifecycle
 * endpoint the token is no client authentication. A deployment that registers
 * a development principal explicitly gets exactly that registration.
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

const RECORDS: Parameters<typeof startAs>[1] = {
  missionRecords: {
    clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
    operators: [{ id: "record-operator", secret: randomUUID(), owners: ["ap-agent"] }],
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

/** A request at the development Lifecycle route under the published development token. */
async function devLifecycle(h: SwitchedAs, missionId: string, members: Json): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${h.issuer}/missions/${encodeURIComponent(missionId)}/lifecycle`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ ...members, nonce: randomUUID() }),
  });
  const text = await res.text();
  let body: Json;
  try {
    body = JSON.parse(text) as Json;
  } catch {
    body = { text };
  }
  return { status: res.status, body };
}

describe("the shipped development principal and the record policy (@spec status#mission-status-authentication, mission-base#management, D1466)", () => {
  it("under the record policy the published development token is refused 401 unauthorized for suspend, resume (on a Mission the registered Lifecycle client suspended), complete, contain and discharge, each Mission unchanged, and at the Lifecycle endpoint it is no client authentication, refused invalid_client", async () => {
    const lifecycleConsole = await newLifecycleClient("dev-principal-console");
    const h = await startAs(["lifecycle-extended", "containment", "discharge"], {
      ...RECORDS,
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
      expect(h.as.kernel.get(suspended.id)?.state).toBe("suspended");
      const attempts: Array<[string, Json]> = [
        [active.id, { operation: "suspend" }],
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
      for (const [id, members] of attempts) {
        const before = structuredClone(h.as.kernel.get(id));
        const refused = await devLifecycle(h, id, members);
        expect(refused.status, `${String(members.operation)}: ${JSON.stringify(refused.body)}`).toBe(401);
        expect(refused.body).toEqual({ error: "unauthorized" });
        expect(h.as.kernel.get(id), String(members.operation)).toEqual(before);
      }
      expect(h.as.kernel.get(active.id)?.state).toBe("active");
      expect(h.as.kernel.get(suspended.id)?.state).toBe("suspended");
      const before = structuredClone(h.as.kernel.get(active.id));
      const advertised = await fetch(`${h.issuer}${LIFECYCLE_ENDPOINT_PATH}`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", "x-service-token": DEV_SERVICE_TOKEN },
        body: new URLSearchParams({ mission_id: active.id, operation: "complete", nonce: randomUUID() }).toString(),
      });
      expect(advertised.status).toBe(400);
      expect(((await advertised.json()) as Json).error).toBe("invalid_client");
      expect(h.as.kernel.get(active.id)).toEqual(before);
    } finally {
      await h.close();
    }
  });

  it("without the record policy the development principal is the default and suspends; under the record policy a deployment's explicit registration is what authenticates, its grants and no more", async () => {
    const cases: Array<[string, Parameters<typeof startAs>[1], number, string]> = [
      ["without the record policy, by default", {}, 200, "suspended"],
      ["the record policy, the principal registered explicitly", { ...RECORDS, serviceTokenPrincipals: { ...DEFAULT_SERVICE_TOKEN_PRINCIPALS } }, 200, "suspended"],
      [
        "the record policy, the token registered explicitly without the Lifecycle grant",
        { ...RECORDS, serviceTokenPrincipals: { [DEV_SERVICE_TOKEN]: { principal_id: "svc:console", scopes: [] } } },
        404,
        "active",
      ],
    ];
    for (const [label, opts, status, state] of cases) {
      const h = await startAs(["lifecycle-extended"], opts);
      try {
        const m = mission(h);
        const answered = await devLifecycle(h, m.id, { operation: "suspend" });
        expect(answered.status, `${label}: ${JSON.stringify(answered.body)}`).toBe(status);
        if (status === 404) expect(answered.body.error, label).toBe("not_found");
        expect(h.as.kernel.get(m.id)?.state, label).toBe(state);
      } finally {
        await h.close();
      }
    }
  });
});
