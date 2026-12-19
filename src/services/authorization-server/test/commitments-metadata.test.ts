/**
 * @spec commitments#metadata, #2095: on the Mission Record configuration the
 * authorization server advertises `mission_commitments_supported` wherever
 * it advertises the base: every enabled capability is a verified one, so the
 * authorization-code approval is the only creation path, and the approval
 * page offers no Progressive ceiling. Each capability that adds another creation path
 * withholds the member. A headless approval service withholds only the
 * Approval Ceremony member, never this one.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { afterAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES,
  OPT_IN_PROVIDER_CAPABILITIES,
  type ProviderCapability,
} from "../src/adapters/capabilities.js";
import { buildAuthorizationServer } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

/** The issuance-only capability set (src/demo/src/issuance-only.ts). */
const ISSUANCE_ONLY: ProviderCapability[] = ["introspection", "revocation-propagation", "derivation-limits"];

/** What a capability needs beside it for the assembly to build. */
const NEEDS: Partial<Record<ProviderCapability, ProviderCapability[]>> = {
  expansion: ["token-revocation"],
  "deferred-approval": ["token-revocation"],
};
/**
 * Standing-payment dispatch is built only beside templates and a budget
 * exposure port, so it is never enabled alone; templates alone withholds the
 * member.
 */
const BUILT_ALONE = APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES.filter((c) => c !== "standing-payment-dispatch");

/** Every capability outside the six: none adds a creation path. */
const OTHERS = [...ALL_PROVIDER_CAPABILITIES, ...OPT_IN_PROVIDER_CAPABILITIES].filter(
  (c) => !APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES.includes(c),
);

const servers: { close: () => void }[] = [];
afterAll(() => {
  for (const s of servers) s.close();
  controlledClock.restore();
});

/**
 * The discovery document of a Mission Record configuration with
 * `capabilities` and these options. The approval service principal is
 * registered, and headless adjudication stays off unless `extra` turns it on.
 */
async function metadata(capabilities: ProviderCapability[], extra: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const as = await buildAuthorizationServer({
    issuer: "http://localhost:0",
    capabilities: new Set(capabilities),
    missionRecords: {
      clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
    },
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    ...extra,
  });
  const server = as.provider.listen(0);
  servers.push(server);
  await new Promise<void>((resolve) => (server.listening ? resolve() : server.once("listening", () => resolve())));
  const { port } = server.address() as { port: number };
  const res = await fetch(`http://localhost:${port}/.well-known/oauth-authorization-server`);
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

describe("the Commitments member on the Mission Record configuration (@spec commitments#metadata, #2095)", () => {
  it("is advertised on a minimal Mission Record configuration, where the authorization-code approval is the only creation path", async () => {
    expect((await metadata([])).mission_commitments_supported).toBe(true);
  });

  it("is advertised where a headless approval service decides, which withholds only the Approval Ceremony member", async () => {
    const meta = await metadata(ISSUANCE_ONLY, { allowHeadlessAdjudication: true });
    expect(meta.mission_commitments_supported).toBe(true);
    expect(meta).not.toHaveProperty("mission_approval_ceremony_supported");
  });

  it.each(BUILT_ALONE.map((c) => [c]))("is withheld where %s adds another creation path", async (capability) => {
    const meta = await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])]);
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_commitments_supported");
  });

  it("is withheld where the approval page offers a Progressive ceiling", async () => {
    const meta = await metadata(ISSUANCE_ONLY, {
      progressive: {
        chainRateBound: { maxDrawdowns: 2, windowSeconds: 3600 },
        actionClasses: { "payments:invoice.read": "consequential_read" },
      },
    });
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_commitments_supported");
  });

  it("is withheld, with the base, where cross-org and status are enabled: neither adds a creation path, but this server does not verify the base rows they bring in", async () => {
    const meta = await metadata([...ISSUANCE_ONLY, "cross-org", "status"]);
    expect(meta.mission_status_supported).toBe(true);
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_commitments_supported");
  });

  it("is withheld, with the base, beside the capabilities that add no creation path but whose base rows this server does not verify", async () => {
    const meta = await metadata([...ISSUANCE_ONLY, ...OTHERS]);
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_commitments_supported");
  });
});
