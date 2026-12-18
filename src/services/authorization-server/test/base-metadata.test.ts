/**
 * @spec mission-base#metadata, #2095: on the Mission Record configuration the
 * authorization server advertises `mission_supported`, and every layer member
 * that adds requirements to the base, only where the base's rows are
 * verified: every enabled capability is one of
 * MISSION_BASE_VERIFIED_CAPABILITIES (so the authorization-code approval is
 * the only creation path) and the approval page offers no Progressive
 * ceiling. Each other capability, a Progressive ceiling and a declared
 * authority dependency withhold the base and every layer member; the record
 * endpoint is still advertised,
 * since it is served. No assembly advertises a layer member without the
 * base, and the Binding Profile member only with the four it composes.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { type AuthorityDependencyDeclaration, AuthorityDependencyResolver } from "@mission/core";
import { AUTHORITY_DEPENDENCIES, parseIdentityState } from "@mission/demo-data";
import { afterAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES,
  MISSION_BASE_VERIFIED_CAPABILITIES,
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

/** Standing-payment dispatch is built only beside templates, which withholds alone. */
const BUILT_ALONE = APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES.filter((c) => c !== "standing-payment-dispatch");

/** Every capability outside the six: none adds a creation path. */
const OTHERS = [...ALL_PROVIDER_CAPABILITIES, ...OPT_IN_PROVIDER_CAPABILITIES].filter(
  (c) => !APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES.includes(c),
);

/** The capabilities that add no creation path but whose base rows this server does not verify. */
const UNVERIFIED = OTHERS.filter((c) => !MISSION_BASE_VERIFIED_CAPABILITIES.includes(c));

/** The members of the documents that add requirements to the base. */
const LAYER_MEMBERS = [
  "mission_intent_supported",
  "mission_approval_ceremony_supported",
  "mission_commitments_supported",
  "mission_derivation_supported",
  "mission_binding_profile_supported",
];

/** The members the Binding Profile composes: the base and the three layers it requires. */
const PROFILE_REQUIRES = [
  "mission_supported",
  "mission_intent_supported",
  "mission_approval_ceremony_supported",
  "mission_commitments_supported",
];

const PROGRESSIVE = {
  progressive: {
    chainRateBound: { maxDrawdowns: 2, windowSeconds: 3600 },
    actionClasses: { "payments:invoice.read": "consequential_read" },
  },
};

const servers: { close: () => void }[] = [];
afterAll(() => {
  for (const s of servers) s.close();
  controlledClock.restore();
});

/** The discovery document of an assembly with `capabilities` and these options. */
async function metadata(
  capabilities: ProviderCapability[],
  extra: Record<string, unknown> = {},
  records = true,
): Promise<Record<string, unknown>> {
  const as = await buildAuthorizationServer({
    issuer: "http://localhost:0",
    capabilities: new Set(capabilities),
    ...(records
      ? {
          missionRecords: {
            clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
            operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
          },
        }
      : {}),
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

/** Withheld: neither the base nor any layer member, and still the record endpoint. */
function expectWithheld(meta: Record<string, unknown>): void {
  expect(meta).not.toHaveProperty("mission_supported");
  for (const member of LAYER_MEMBERS) expect(meta).not.toHaveProperty(member);
  expect(meta.mission_record_endpoint).toBe(`${meta.issuer as string}/missions`);
}

describe("the base member on the Mission Record configuration (@spec mission-base#metadata, #2095)", () => {
  it("is advertised with Derivation and the record endpoint with no optional capability and with the issuance-only set, with or without a headless approval service", async () => {
    expect([...ISSUANCE_ONLY].sort()).toEqual([...MISSION_BASE_VERIFIED_CAPABILITIES].sort());
    for (const [capabilities, extra] of [[[], {}], [ISSUANCE_ONLY, {}], [ISSUANCE_ONLY, { allowHeadlessAdjudication: true }]] as const) {
      const meta = await metadata([...capabilities], extra);
      expect(meta.mission_supported).toBe(true);
      expect(meta.mission_derivation_supported).toBe(true);
      expect(meta.mission_record_endpoint).toBe(`${meta.issuer as string}/missions`);
    }
  });

  it("is withheld, with every layer member, where template dispatch, child creation, Expansion, device authorization or Deferred Mission Approval adds another creation path, and the record endpoint is still advertised", async () => {
    expect(BUILT_ALONE.length).toBe(5);
    for (const capability of BUILT_ALONE) {
      expectWithheld(await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])]));
    }
  });

  it("is withheld, with every layer member, where the approval page offers a Progressive ceiling, and the record endpoint is still advertised", async () => {
    expectWithheld(await metadata(ISSUANCE_ONLY, PROGRESSIVE));
  });

  it("is withheld, with every layer member, where a declared authority dependency is configured, whose reconciler can suspend a Mission outside every capability, and the record endpoint is still advertised", async () => {
    const declaration = AUTHORITY_DEPENDENCIES[0] as AuthorityDependencyDeclaration;
    expect(declaration.enforcement.lifecycle).toBe(true);
    const resolver = new AuthorityDependencyResolver({
      issuer: "http://localhost:0",
      read: async () => [{ sub: "alice" }],
      parse: (raw) => parseIdentityState(raw),
    });
    for (const capabilities of [[], ISSUANCE_ONLY]) {
      expectWithheld(await metadata([...capabilities], { authorityDependency: { declaration, resolver } }));
    }
  });

  it("is withheld, with every layer member, beside each capability that adds no creation path but whose base rows this server does not verify, and the record endpoint is still advertised", async () => {
    expect(UNVERIFIED.length).toBeGreaterThan(0);
    for (const capability of UNVERIFIED) {
      expectWithheld(await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])]));
    }
  });

  it("is withheld, with every layer member, where the Mission Record policy states exclusive control for a client issued no refresh tokens and lets it end its own Missions, and advertised where that client is issued refresh tokens or the policy does not name it with exclusive control and mission:end (@spec mission-base#lineage, mission-base#lifecycle, #2095, D1411)", async () => {
    const client = (grantTypes: string[]) => ({
      client_id: "none-eligible",
      client_secret: "none-eligible-secret-0123456789abcdef",
      // The client credentials grant a policy entry needs is its own.
      grant_types: [...grantTypes, "client_credentials"],
      response_types: ["code"],
      redirect_uris: ["https://none-eligible.example/cb"],
      token_endpoint_auth_method: "client_secret_basic",
    });
    /** The Mission Record policy, naming the client with these scope values and exclusive control, or not at all. */
    const policy = (scopes?: ("mission:read" | "mission:end")[], exclusiveControl = true) => ({
      missionRecords: {
        clients: [{ id: "ap-agent", scopes: ["mission:read"] }, ...(scopes ? [{ id: "none-eligible", scopes, exclusiveControl }] : [])],
        operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent", "none-eligible"] }],
      },
    });
    for (const capabilities of [[], ISSUANCE_ONLY]) {
      const none = { testClients: [client(["authorization_code"])], ...policy(["mission:read", "mission:end"]) };
      expectWithheld(await metadata([...capabilities], none));
      const refresh = { testClients: [client(["authorization_code", "refresh_token"])], ...policy(["mission:read", "mission:end"]) };
      expect((await metadata([...capabilities], refresh)).mission_supported).toBe(true);
      // Confidential client authentication alone, a policy to read, or a
      // policy to end that states no exclusive control, gives no client the none form.
      for (const scopes of [undefined, ["mission:read"] as ("mission:read" | "mission:end")[]]) {
        const refused = { testClients: [client(["authorization_code"])], ...policy(scopes) };
        expect((await metadata([...capabilities], refused)).mission_supported, String(scopes)).toBe(true);
      }
      const endOnly = { testClients: [client(["authorization_code"])], ...policy(["mission:read", "mission:end"], false) };
      expect((await metadata([...capabilities], endOnly)).mission_supported).toBe(true);
    }
  });

  it("no assembly advertises a layer member without the base, and none outside the Mission Record configuration advertises either", async () => {
    const assemblies: Record<string, unknown>[] = [
      await metadata([]),
      await metadata(ISSUANCE_ONLY, { allowHeadlessAdjudication: true }),
      await metadata(ISSUANCE_ONLY, PROGRESSIVE),
      await metadata([...ISSUANCE_ONLY, "device-authorization"]),
      await metadata([...ISSUANCE_ONLY, "templates"], { allowHeadlessAdjudication: true }),
      await metadata([...ISSUANCE_ONLY, ...OTHERS]),
    ];
    for (const meta of assemblies) {
      const layers = LAYER_MEMBERS.filter((m) => meta[m] === true);
      if (layers.length > 0) expect(meta.mission_supported).toBe(true);
      if (meta.mission_binding_profile_supported === true) {
        for (const member of PROFILE_REQUIRES) expect(meta[member], member).toBe(true);
      }
    }
    const outside = await metadata(ISSUANCE_ONLY, {}, false);
    expect(outside).not.toHaveProperty("mission_supported");
    for (const member of LAYER_MEMBERS) expect(outside).not.toHaveProperty(member);
  });
});

describe("the Binding Profile member on the Mission Record configuration (@spec binding-profile#conformance, #2095)", () => {
  it("is advertised, with the base, Mission Intent, the Approval Ceremony and Commitments, with no optional capability and with the issuance-only set, where no headless approval service decides", async () => {
    for (const capabilities of [[], ISSUANCE_ONLY]) {
      const meta = await metadata(capabilities);
      expect(meta.mission_binding_profile_supported).toBe(true);
      for (const member of PROFILE_REQUIRES) expect(meta[member], member).toBe(true);
    }
  });

  it("is withheld where a headless approval service may decide, which withholds the Approval Ceremony while the base stays advertised", async () => {
    const meta = await metadata(ISSUANCE_ONLY, { allowHeadlessAdjudication: true });
    expect(meta.mission_supported).toBe(true);
    expect(meta).not.toHaveProperty("mission_approval_ceremony_supported");
    expect(meta).not.toHaveProperty("mission_binding_profile_supported");
  });
});
