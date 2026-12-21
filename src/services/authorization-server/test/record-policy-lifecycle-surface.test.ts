/**
 * @spec status#mission-lifecycle-endpoint, status#as-metadata,
 * mission-base#management (W2 slice 6, D1441 F): beside the Mission Record
 * policy the record `DELETE` revokes, so `lifecycle-revoke` is not a Mission
 * Lifecycle operation there. With it as the only Lifecycle capability, the
 * endpoint is neither served nor advertised: the form route answers 404 and
 * neither discovery document carries a Lifecycle member. Without the policy
 * the same capability serves and advertises the endpoint, and beside the
 * policy another Lifecycle operation still does.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { randomUUID } from "node:crypto";
import { afterAll, describe, expect, it, vi } from "vitest";
import type { ProviderCapability } from "../src/index.js";
import { type Json, metadata, startAs } from "./capability-switch.helper.js";

afterAll(() => controlledClock.restore());

const RECORDS: Parameters<typeof startAs>[1] = {
  missionRecords: {
    clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
    operators: [{ id: "record-operator", secret: randomUUID(), owners: ["ap-agent"] }],
  },
};

/** The Mission Lifecycle endpoint's members, and the Status signing algorithms it alone advertises here. */
const LIFECYCLE_MEMBERS = [
  "mission_lifecycle_endpoint",
  "mission_lifecycle_endpoint_auth_methods_supported",
  "mission_lifecycle_endpoint_auth_signing_alg_values_supported",
  "mission_status_signing_alg_values_supported",
];

interface Surface {
  issuer: string;
  meta: Json;
  rfc8414: Json;
  form: { status: number; text: string };
}

/** Served: the form route reads the request and refuses the unauthenticated caller before any operation. */
function expectServed(form: Surface["form"]): void {
  expect(form.status, form.text).toBe(400);
  expect(JSON.parse(form.text)).toMatchObject({ error: "invalid_client", error_description: "client authentication is required" });
}

/** Both discovery documents, and an unauthenticated revoke posted to the form route. */
async function surface(capabilities: ProviderCapability[], records: boolean): Promise<Surface> {
  const h = await startAs(capabilities, records ? RECORDS : {});
  try {
    const meta = await metadata(h);
    const rfc8414 = (await (await fetch(`${h.issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
    const res = await fetch(`${h.issuer}/mission/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ mission_id: "msn_unknown_0000000000000000000000", operation: "revoke", nonce: randomUUID() }).toString(),
    });
    return { issuer: h.issuer, meta, rfc8414, form: { status: res.status, text: await res.text() } };
  } finally {
    await h.close();
  }
}

describe("the record policy takes revoke from the Mission Lifecycle endpoint (@spec status#mission-lifecycle-endpoint, status#as-metadata, mission-base#management, W2 slice 6, D1441 F)", () => {
  it("beside the policy, lifecycle-revoke alone serves no Lifecycle endpoint: the form route answers 404, and neither discovery document advertises a Lifecycle member, though both advertise the record endpoint", async () => {
    const s = await surface(["lifecycle-revoke"], true);
    expect(s.form.status, s.form.text).toBe(404);
    expect(s.form.text).toBe("Not Found");
    for (const doc of [s.meta, s.rfc8414]) {
      expect(doc.mission_record_endpoint).toBe(`${s.issuer}/missions`);
      for (const member of LIFECYCLE_MEMBERS) expect(doc, member).not.toHaveProperty(member);
    }
  });

  it("without the policy, the same capability serves the form route and advertises the endpoint", async () => {
    const s = await surface(["lifecycle-revoke"], false);
    expectServed(s.form);
    expect(s.meta.mission_lifecycle_endpoint).toBe(`${s.issuer}/mission/lifecycle`);
    expect(s.meta.mission_status_signing_alg_values_supported).toEqual(["ES256"]);
  });

  it("beside the policy, another Lifecycle operation keeps the form route served and the endpoint advertised in both documents", async () => {
    const s = await surface(["lifecycle-revoke", "lifecycle-extended"], true);
    expectServed(s.form);
    for (const doc of [s.meta, s.rfc8414]) {
      expect(doc.mission_lifecycle_endpoint).toBe(`${s.issuer}/mission/lifecycle`);
      expect(doc.mission_status_signing_alg_values_supported).toEqual(["ES256"]);
    }
  });
});
