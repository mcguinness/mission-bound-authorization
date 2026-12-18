/**
 * @spec mission-base#metadata, intent#metadata, binding-profile#conformance
 * (#2095, D1415): both demo clients discover each Mission layer and profile
 * from its own metadata member. `mission_supported` declares that the issuer
 * accepts base-only requests, and its absence declares only that it does
 * not, never that the issuer issues no Missions. One test per deployment of
 * the ruling's table, each served as the issuer's metadata:
 *
 * | Deployment                             | Members advertised                                        |
 * |----------------------------------------|-----------------------------------------------------------|
 * | the base only                          | `mission_supported`                                       |
 * | the base, Mission Intent optional      | `mission_supported`, `mission_intent_supported`           |
 * | Mission Intent required for every one  | `mission_intent_supported`                                |
 * | the Binding Profile required           | the profile's member and its layers', not the base's      |
 * | an independent profile required        | that profile's own member only                            |
 *
 * The issuance-only walkthrough sends `mission_intent` where the issuer
 * advertises Mission Intent, a base-only request where it advertises only
 * `mission_supported`, and nothing elsewhere. The approval client
 * (`submitMissionApproval`) always carries an Intent: it pushes where the
 * issuer advertises Mission Intent and, when it requires the Binding Profile,
 * only where the issuer advertises the profile. Every server is a stub that
 * refuses the pushed request, so each test ends at the PAR boundary.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { exportJWK, generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { PLAIN_RS_AUDIENCE, runWalkthrough } from "../src/issuance-only.js";
import { confirmBaseMission, confirmMission } from "../src/mission-confirmation.js";
import { submitMissionApproval } from "../src/oauth-client.js";

const AS_URL = "http://localhost:14982";
const METADATA_URL = `${AS_URL}/.well-known/oauth-authorization-server`;
const PAR_URL = `${AS_URL}/request`;
const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;

/** The issuer and the endpoint paths the reference deployment pins. */
const PINNED = {
  issuer: AS_URL,
  mission_record_endpoint: `${AS_URL}/missions`,
  pushed_authorization_request_endpoint: PAR_URL,
  token_endpoint: `${AS_URL}/token`,
};
const ROWS = {
  baseOnly: { ...PINNED, mission_supported: true },
  baseWithOptionalIntent: { ...PINNED, mission_supported: true, mission_intent_supported: true },
  intentRequired: { ...PINNED, mission_intent_supported: true },
  profileRequired: {
    ...PINNED,
    mission_intent_supported: true,
    mission_approval_ceremony_supported: true,
    mission_commitments_supported: true,
    mission_binding_profile_supported: true,
  },
  // An independently defined profile's own member, which neither client reads.
  independentProfile: { ...PINNED, example_workload_profile_supported: true },
} satisfies Record<string, Record<string, unknown>>;

let agentClientJwk: Record<string, unknown>;

beforeAll(async () => {
  // No issuer is legacy: every check runs.
  process.env.MISSION_LEGACY_ISSUERS = "";
  const { privateKey } = await generateKeyPair("ES256", { extractable: true });
  agentClientJwk = { ...(await exportJWK(privateKey)), kid: "ap-agent-auth" };
});

afterAll(() => {
  if (previousLegacyIssuers === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
  else process.env.MISSION_LEGACY_ISSUERS = previousLegacyIssuers;
  controlledClock.restore();
});

/**
 * Serve `metadata` as the issuer's and refuse every other request, run
 * `client`, and return the pushed request's parameters (undefined where
 * nothing was pushed) and the calls made, in order.
 */
async function against(
  metadata: Record<string, unknown>,
  client: () => Promise<unknown>,
): Promise<{ outcome: unknown; pushed: URLSearchParams | undefined; urls: string[] }> {
  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) =>
    String(url) === METADATA_URL ? Response.json(metadata) : Response.json({ error: "invalid_request" }, { status: 400 }),
  );
  try {
    const outcome = await client().then(
      () => "completed",
      (e: Error) => e.message,
    );
    const urls = spy.mock.calls.map(([url]) => String(url));
    const par = spy.mock.calls.find(([url]) => String(url) === PAR_URL);
    const pushed = par ? new URLSearchParams(String((par[1] as RequestInit).body)) : undefined;
    return { outcome, pushed, urls };
  } finally {
    spy.mockRestore();
  }
}

const walkthrough = () =>
  runWalkthrough({
    configuration: "jwt-only",
    asUrl: AS_URL,
    rsUrl: "http://localhost:14983",
    audience: PLAIN_RS_AUDIENCE,
    agentClientJwk,
    approverServiceToken: "unused",
    operator: { id: "unused", secret: "unused" },
    lifecycleServiceToken: "unused",
  });

/** The walkthrough's run against `metadata`: it discovers first, and pushes at most once. */
async function walk(metadata: Record<string, unknown>) {
  const run = await against(metadata, walkthrough);
  expect(run.urls[0]).toBe(METADATA_URL);
  if (run.pushed) {
    // The pushed request is refused, so the walkthrough records it and stops.
    expect(run.outcome).toBe("completed");
    expect(run.urls).toEqual([METADATA_URL, PAR_URL]);
    expect(run.pushed.get("mission_expires_in")).toBe("86400");
    expect(run.pushed.get("authorization_details")).toBeTruthy();
  }
  return run;
}

describe("the issuance-only walkthrough discovers each Mission layer from its own member (@spec mission-base#metadata, intent#metadata, #2095, D1415)", () => {
  it("the base only: pushes a base-only request, with no mission_intent (@spec mission-base#metadata, #2095, D1415)", async () => {
    const run = await walk(ROWS.baseOnly);
    expect(run.pushed?.has("mission_intent")).toBe(false);
  });

  it("the base with Mission Intent optional: pushes a request carrying mission_intent (@spec mission-base#metadata, intent#metadata, #2095, D1415)", async () => {
    const run = await walk(ROWS.baseWithOptionalIntent);
    expect(JSON.parse(run.pushed?.get("mission_intent") as string).intent.target_resources).toEqual([PLAIN_RS_AUDIENCE]);
  });

  it("Mission Intent required for every Mission, with no mission_supported: pushes a request carrying mission_intent (@spec mission-base#metadata, intent#metadata, #2095, D1415)", async () => {
    const run = await walk(ROWS.intentRequired);
    expect(run.pushed?.has("mission_intent")).toBe(true);
  });

  it("the Binding Profile required for every Mission, with no mission_supported: pushes a request carrying mission_intent (@spec mission-base#metadata, intent#metadata, #2095, D1415)", async () => {
    const run = await walk(ROWS.profileRequired);
    expect(run.pushed?.has("mission_intent")).toBe(true);
  });

  it("an independently defined profile required, advertising only its own member: refuses before PAR and pushes nothing (@spec mission-base#metadata, #2095, D1415)", async () => {
    const run = await walk(ROWS.independentProfile);
    expect(run.outcome).toBe("Mission request unsupported");
    expect(run.pushed).toBeUndefined();
    expect(run.urls).toEqual([METADATA_URL]);
  });

  it("confirms a base-only Mission by mission_id and mission_expires_at, with or without a refresh token as its renewal form decides, and refuses a response to a request that carried an Intent, or names none, but omits its hash and Subject (@spec mission-base#token-response, mission-base#lineage, intent#confirming, #2095, D1415)", () => {
    const intent = { goal: "Read the quarterly reports", target_resources: [PLAIN_RS_AUDIENCE], expires_at: "2027-01-01T00:00:00Z" };
    const response = {
      access_token: "at",
      refresh_token: "rt",
      mission_id: "msn_base",
      mission_expires_at: new Date(Date.now() + 3600_000).toISOString(),
    };
    expect(confirmBaseMission(response)).toBe("msn_base");
    expect(() => confirmBaseMission({ ...response, mission_id: undefined })).toThrow("Unconfirmed Mission response");
    // @spec mission-base#lineage (D1415): a `none` Mission's first response
    // carries no refresh token and confirms; a refresh token that is carried
    // must be usable.
    const { refresh_token: _rt, ...none } = response;
    expect(confirmBaseMission(none)).toBe("msn_base");
    expect(() => confirmBaseMission({ ...response, refresh_token: "" })).toThrow("Unconfirmed Mission response");
    // A request that carried an Intent is never confirmed as base-only, nor
    // is one whose Intent cannot be read back.
    expect(() => confirmMission(AS_URL, intent, response, "alice")).toThrow("Unconfirmed Mission response");
    expect(() => confirmMission(AS_URL, undefined, response, "alice")).toThrow("Unconfirmed Mission response");
  });
});

/** The approval client's two requests against `metadata`: one carrying an Intent, and one requiring the Binding Profile. */
async function submit(metadata: Record<string, unknown>) {
  const opts = {
    missionIntent: JSON.stringify({ intent: { goal: "Read approved invoices", target_resources: [CANONICAL_RESOURCE], expires_at: "2027-01-01T00:00:00Z" } }),
    authorizationDetails: JSON.stringify([{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }]),
  };
  const intent = await against(metadata, () => submitMissionApproval(AS_URL, agentClientJwk, opts));
  const profile = await against(metadata, () => submitMissionApproval(AS_URL, agentClientJwk, { ...opts, requireBindingProfile: true }));
  for (const run of [intent, profile]) {
    expect(run.urls[0]).toBe(METADATA_URL);
    // A pushed request carries the Intent, and is refused by the stub.
    if (run.pushed) {
      expect(run.outcome).toMatch(/^PAR failed: 400/);
      expect(run.pushed.has("mission_intent")).toBe(true);
      expect(run.urls).toEqual([METADATA_URL, PAR_URL]);
    } else {
      expect(run.urls).toEqual([METADATA_URL]);
    }
  }
  return { intent, profile };
}

describe("the approval client discovers Mission Intent and the Binding Profile each from its own member (@spec mission-base#metadata, intent#metadata, binding-profile#conformance, #2095, D1415)", () => {
  it("the base only: refuses its Intent request and its profile request before PAR (@spec mission-base#metadata, intent#metadata, #2095, D1415)", async () => {
    const { intent, profile } = await submit(ROWS.baseOnly);
    expect(intent.outcome).toBe("Mission Intent unsupported");
    expect(profile.outcome).toBe("Mission profile unavailable");
  });

  it("the base with Mission Intent optional: pushes its Intent request, and refuses its profile request before PAR (@spec mission-base#metadata, intent#metadata, #2095, D1415)", async () => {
    const { intent, profile } = await submit(ROWS.baseWithOptionalIntent);
    expect(intent.pushed).toBeDefined();
    expect(profile.outcome).toBe("Mission profile unavailable");
  });

  it("Mission Intent required for every Mission, with no mission_supported: pushes its Intent request, and refuses its profile request before PAR (@spec mission-base#metadata, intent#metadata, #2095, D1415)", async () => {
    const { intent, profile } = await submit(ROWS.intentRequired);
    expect(intent.pushed).toBeDefined();
    expect(profile.outcome).toBe("Mission profile unavailable");
  });

  it("the Binding Profile required for every Mission, with no mission_supported: pushes its Intent request and its profile request (@spec mission-base#metadata, binding-profile#conformance, #2095, D1415)", async () => {
    const { intent, profile } = await submit(ROWS.profileRequired);
    expect(intent.pushed).toBeDefined();
    expect(profile.pushed).toBeDefined();
  });

  it("an independently defined profile required, advertising only its own member: refuses its Intent request and its profile request before PAR (@spec mission-base#metadata, #2095, D1415)", async () => {
    const { intent, profile } = await submit(ROWS.independentProfile);
    expect(intent.outcome).toBe("Mission Intent unsupported");
    expect(profile.outcome).toBe("Mission profile unavailable");
  });
});
