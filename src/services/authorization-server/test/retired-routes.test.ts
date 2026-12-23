/**
 * @spec status#mission-lifecycle-endpoint, status#as-metadata,
 * mission-base#management (W2 slices 6 and 7, D1441): the Mission Record
 * endpoint is the one surface for a signed Mission state read and for
 * revocation, with or without the record policy.
 *
 * The Mission Status endpoint (`POST /mission/status`) and the development
 * `GET /missions/{id}/status` are not served: each answers 404, and neither
 * discovery document advertises the Status endpoint's members. `revoke` is
 * not a Mission Lifecycle operation: the form route and the development route
 * refuse it `invalid_request` before any Mission is looked up, alike for a
 * known and an unknown Mission, which stays as it was. On a deployment
 * serving `lifecycle-extended` alone, every operation outside it, and an
 * unrecognized or absent one, is refused the same way, as is each base
 * operation on a deployment serving containment alone. The Lifecycle endpoint
 * is served and advertised exactly where a Lifecycle operation is enabled.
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
import { DEFAULT_SERVICE_TOKEN_PRINCIPALS, MISSION_LIFECYCLE_SCOPE, type MissionRecord, type ProviderCapability } from "../src/index.js";
import { AUDIENCE, type Json, metadata, type SwitchedAs, startAs } from "./capability-switch.helper.js";
import { lifecycleRequest, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

afterAll(() => controlledClock.restore());

const RECORDS: Parameters<typeof startAs>[1] = {
  missionRecords: {
    clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
    operators: [{ id: "record-operator", secret: randomUUID(), owners: ["ap-agent"] }],
  },
};
const UNKNOWN = "msn_unknown_0000000000000000000000";

/** The retired Status endpoint's metadata members. */
const STATUS_ENDPOINT_MEMBERS = [
  "mission_status_endpoint",
  "mission_status_endpoint_auth_methods_supported",
  "mission_status_endpoint_auth_signing_alg_values_supported",
];

/** The Mission Lifecycle endpoint's members, and the Status signing algorithms its responses use. */
const LIFECYCLE_MEMBERS = [
  "mission_lifecycle_endpoint",
  "mission_lifecycle_endpoint_auth_methods_supported",
  "mission_lifecycle_endpoint_auth_signing_alg_values_supported",
  "mission_status_signing_alg_values_supported",
];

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
    approvalEventId: `apev-retired-${randomUUID()}`,
  });
}

/** Both discovery documents. */
async function documents(h: SwitchedAs): Promise<Json[]> {
  const rfc8414 = (await (await fetch(`${h.issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
  return [await metadata(h), rfc8414];
}

describe("the retired Mission Status routes are neither served nor advertised, with or without the record policy (@spec status#as-metadata, mission-base#management, W2 slice 7, D1441)", () => {
  it("the Status endpoint (POST /mission/status) and the development status route (GET /missions/{id}/status) answer 404 for a known Mission, and neither discovery document advertises the Status endpoint's members", async () => {
    for (const records of [false, true]) {
      const label = records ? "with the record policy" : "without the record policy";
      const h = await startAs(["status", "lifecycle-extended"], records ? RECORDS : {});
      try {
        const m = mission(h);
        const post = await fetch(`${h.issuer}/mission/status`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ mission_id: m.id, nonce: randomUUID() }).toString(),
        });
        expect(post.status, label).toBe(404);
        expect(await post.text(), label).toBe("Not Found");
        const dev = await fetch(`${h.issuer}/missions/${m.id}/status?nonce=${randomUUID()}`, {
          headers: { "x-service-token": DEV_SERVICE_TOKEN },
        });
        expect(dev.status, label).toBe(404);
        expect(dev.headers.get("content-type") ?? "", label).not.toContain("mission-status-response+jwt");
        expect(await dev.text(), label).toBe("Not Found");
        for (const doc of await documents(h)) {
          for (const member of STATUS_ENDPOINT_MEMBERS) expect(doc, `${label}: ${member}`).not.toHaveProperty(member);
          if (records) expect(doc.mission_status_supported, label).toBe(true);
        }
      } finally {
        await h.close();
      }
    }
  });
});

describe("revoke is not a Mission Lifecycle operation (@spec status#mission-lifecycle-endpoint, mission-base#management, W2 slice 7, D1441)", () => {
  it("is refused invalid_request as an unsupported operation on the form route with or without the record policy, and on the development route where it is served, without the record policy, alike for a known and an unknown Mission, which stays unchanged", async () => {
    const unsupported = { error: "invalid_request", error_description: "operation revoke is not supported" };
    for (const records of [false, true]) {
      const label = records ? "with the record policy" : "without the record policy";
      const lifecycleConsole = await newLifecycleClient(`retired-console-${records ? "records" : "plain"}`);
      // With the record policy the development token is registered
      // explicitly, and the development route is still not served (D1468).
      const h = await startAs(["lifecycle-extended"], {
        ...(records ? { ...RECORDS, serviceTokenPrincipals: { ...DEFAULT_SERVICE_TOKEN_PRINCIPALS } } : {}),
        testClients: [lifecycleConsole.metadata],
        lifecycleClientGrants: { [lifecycleConsole.clientId]: [MISSION_LIFECYCLE_SCOPE] },
      });
      try {
        const m = mission(h);
        const before = h.as.kernel.get(m.id);
        const nonce = randomUUID();
        const form = await lifecycleRequest(h.issuer, lifecycleConsole, { mission_id: m.id, operation: "revoke", nonce });
        const formUnknown = await lifecycleRequest(h.issuer, lifecycleConsole, { mission_id: UNKNOWN, operation: "revoke", nonce });
        expect(form.status, `${label}: ${form.text}`).toBe(400);
        expect(form.json, label).toMatchObject(unsupported);
        expect(formUnknown.status, label).toBe(400);
        expect(formUnknown.json, label).toEqual(form.json);
        const dev = async (id: string) => {
          const res = await fetch(`${h.issuer}/missions/${id}/lifecycle`, {
            method: "POST",
            headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
            body: JSON.stringify({ operation: "revoke", nonce }),
          });
          return { status: res.status, text: await res.text() };
        };
        const devKnown = await dev(m.id);
        if (records) {
          expect(devKnown, label).toEqual({ status: 404, text: "Not Found" });
        } else {
          expect(devKnown.status, `${label}: ${devKnown.text}`).toBe(400);
          expect(JSON.parse(devKnown.text), label).toMatchObject(unsupported);
        }
        expect(await dev(UNKNOWN), label).toEqual(devKnown);
        expect(h.as.kernel.get(m.id), label).toEqual(before);
      } finally {
        await h.close();
      }
    }
  });
});

describe("a deployment serving lifecycle-extended alone: operations outside the class (@spec status#mission-lifecycle-endpoint, #1182)", () => {
  /** A deployment serving `suspend`, `resume` and `complete` alone, its console, and an active Mission. */
  async function extendedOnly() {
    const lifecycleConsole = await newLifecycleClient("extended-only-console");
    const h = await startAs(["lifecycle-extended"], {
      testClients: [lifecycleConsole.metadata],
      lifecycleClientGrants: { [lifecycleConsole.clientId]: [MISSION_LIFECYCLE_SCOPE] },
    });
    const send = (missionId: string, members: Record<string, string>) =>
      lifecycleRequest(h.issuer, lifecycleConsole, { mission_id: missionId, ...members });
    return { h, send, m: mission(h) };
  }

  it("refuses every operation the deployment has not adopted invalid_request before looking up the Mission, leaving it unchanged", async () => {
    const { h, send, m } = await extendedOnly();
    try {
      const before = h.as.kernel.get(m.id);
      for (const operation of ["revoke", "discharge", "contain"]) {
        const nonce = `nonce-${operation}`;
        const known = await send(m.id, { operation, nonce });
        const unknown = await send(UNKNOWN, { operation, nonce });
        expect(known.status, `${operation}: ${known.text}`).toBe(400);
        expect(known.json?.error, operation).toBe("invalid_request");
        // The refusal names the deployment, not the Mission: a known and an
        // unknown Mission get the same response.
        expect(unknown.status, operation).toBe(known.status);
        expect(unknown.json, operation).toEqual(known.json);
      }
      const after = h.as.kernel.get(m.id);
      expect(after?.state).toBe("active");
      expect(after?.version).toBe(before?.version);
    } finally {
      await h.close();
    }
  });

  it("refuses an unrecognized or absent operation invalid_request before looking up the Mission", async () => {
    const { h, send, m } = await extendedOnly();
    try {
      const before = h.as.kernel.get(m.id);
      for (const members of [
        { operation: "unadopted_extension", nonce: "nonce-unrecognized" },
        { operation: "constructor", nonce: "nonce-prototype-key" },
        { nonce: "nonce-absent-operation" },
      ]) {
        const known = await send(m.id, members);
        const unknown = await send(UNKNOWN, members);
        expect(known.status, `${JSON.stringify(members)}: ${known.text}`).toBe(400);
        expect(known.json?.error).toBe("invalid_request");
        expect(unknown.status).toBe(400);
        expect(unknown.json).toEqual(known.json);
      }
      const after = h.as.kernel.get(m.id);
      expect(after?.state).toBe("active");
      expect(after?.version).toBe(before?.version);
    } finally {
      await h.close();
    }
  });
});

describe("a deployment serving containment alone: the base operations outside it (@spec status#mission-lifecycle-endpoint, status#conformance, #1182)", () => {
  it("refuses suspend, resume and complete invalid_request before looking up the Mission, alike for a known and an unknown Mission, leaving it unchanged", async () => {
    const lifecycleConsole = await newLifecycleClient("containment-only-console");
    const h = await startAs(["containment"], {
      testClients: [lifecycleConsole.metadata],
      lifecycleClientGrants: { [lifecycleConsole.clientId]: [MISSION_LIFECYCLE_SCOPE] },
    });
    try {
      const m = mission(h);
      const before = h.as.kernel.get(m.id);
      for (const operation of ["suspend", "resume", "complete"]) {
        const nonce = `nonce-${operation}`;
        const known = await lifecycleRequest(h.issuer, lifecycleConsole, { mission_id: m.id, operation, nonce });
        const unknown = await lifecycleRequest(h.issuer, lifecycleConsole, { mission_id: UNKNOWN, operation, nonce });
        expect(known.status, `${operation}: ${known.text}`).toBe(400);
        expect(known.json?.error, operation).toBe("invalid_request");
        expect(unknown.status, operation).toBe(known.status);
        expect(unknown.json, operation).toEqual(known.json);
      }
      expect(h.as.kernel.get(m.id)).toEqual(before);
    } finally {
      await h.close();
    }
  });
});

describe("the Mission Lifecycle endpoint is served and advertised exactly where a Lifecycle operation is enabled (@spec status#mission-lifecycle-endpoint, status#as-metadata, mission-base#management, W2 slices 6 and 7, D1441)", () => {
  /** Both discovery documents, and an unauthenticated suspend posted to the form route. */
  async function surface(capabilities: ProviderCapability[], records: boolean) {
    const h = await startAs(capabilities, records ? RECORDS : {});
    try {
      const res = await fetch(`${h.issuer}/mission/lifecycle`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ mission_id: UNKNOWN, operation: "suspend", nonce: randomUUID() }).toString(),
      });
      return { issuer: h.issuer, docs: await documents(h), form: { status: res.status, text: await res.text() } };
    } finally {
      await h.close();
    }
  }

  it("with no Lifecycle operation enabled, with or without the record policy, the form route answers 404 and neither discovery document advertises a Lifecycle member", async () => {
    for (const records of [false, true]) {
      const label = records ? "with the record policy" : "without the record policy";
      const s = await surface([], records);
      expect(s.form.status, `${label}: ${s.form.text}`).toBe(404);
      expect(s.form.text, label).toBe("Not Found");
      for (const doc of s.docs) {
        for (const member of LIFECYCLE_MEMBERS) expect(doc, `${label}: ${member}`).not.toHaveProperty(member);
        if (records) expect(doc.mission_record_endpoint, label).toBe(`${s.issuer}/missions`);
      }
    }
  });

  it("with lifecycle-extended, with or without the record policy, the form route is served, reading the request and refusing the unauthenticated caller, and discovery advertises the endpoint and the Status signing algorithms, in both documents beside the policy", async () => {
    for (const records of [false, true]) {
      const label = records ? "with the record policy" : "without the record policy";
      const s = await surface(["lifecycle-extended"], records);
      expect(s.form.status, `${label}: ${s.form.text}`).toBe(400);
      expect(JSON.parse(s.form.text), label).toMatchObject({ error: "invalid_client", error_description: "client authentication is required" });
      for (const doc of records ? s.docs : s.docs.slice(0, 1)) {
        expect(doc.mission_lifecycle_endpoint, label).toBe(`${s.issuer}/mission/lifecycle`);
        expect(doc.mission_status_signing_alg_values_supported, label).toEqual(["ES256"]);
      }
    }
  });
});
