/**
 * @spec mission-base#metadata, binding-profile#conformance (#2095, D1415): on
 * the Mission Record configuration each member declares its own document,
 * independently of the others. `mission_supported` declares that a base-only
 * Mission request is accepted; each layer's member that the layer is
 * implemented; `mission_binding_profile_supported` that the profile applies
 * to every Mission. One test per deployment row:
 *
 * - base only (`base-only`): `mission_supported`, and no layer or profile
 *   member;
 * - base with optional Intent (`intent-optional`): `mission_supported`,
 *   `mission_intent_supported` and each other layer, and no profile member;
 * - Intent required for every Mission (`intent-required` where a headless
 *   approval service may decide): `mission_intent_supported` with
 *   Commitments and Derivation, and neither `mission_supported` nor the
 *   profile member;
 * - Binding Profile required for every Mission (`intent-required`, the
 *   default): the profile member with the three layers it requires, and not
 *   `mission_supported`.
 *
 * An independent external profile required for every Mission has no member
 * on this server, so that row is not exercised here.
 *
 * Every member is still advertised only where its rows are verified: every
 * enabled capability is one of MISSION_BASE_VERIFIED_CAPABILITIES (so the
 * authorization-code approval is the only creation path), the approval page
 * offers no Progressive ceiling, no declared authority dependency is
 * configured, no client receives the `none` form, and the kernel is not
 * kept. Anywhere else each configuration withholds every member, and the
 * record endpoint, which is served, is still advertised. Token Exchange
 * alone is verified for the base only: beside it `mission_supported` is
 * advertised and every layer member withheld (Stage 3 W1a RC6, D1424).
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { readFileSync } from "node:fs";
import { type AuthorityDependencyDeclaration, AuthorityDependencyResolver } from "@mission/core";
import { AUTHORITY_DEPENDENCIES, parseIdentityState } from "@mission/demo-data";
import { afterAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES,
  EXCHANGE_TOKEN_TYPE_CAPABILITIES,
  MISSION_BASE_ONLY_VERIFIED_CAPABILITIES,
  MISSION_BASE_VERIFIED_CAPABILITIES,
  OPT_IN_PROVIDER_CAPABILITIES,
  type ProviderCapability,
} from "../src/adapters/capabilities.js";
import { TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { buildAuthorizationServer, type MissionLayers } from "../src/index.js";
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

/** The layers the Binding Profile requires for every Mission. */
const PROFILE_REQUIRES = [
  "mission_intent_supported",
  "mission_approval_ceremony_supported",
  "mission_commitments_supported",
];

/** Every Mission member a configuration can advertise: the base's, each layer's and the profile's. */
const ALL_MEMBERS = ["mission_supported", ...LAYER_MEMBERS];

/** The three configurations of the Mission Record assembly. */
const LAYERS: MissionLayers[] = ["base-only", "intent-optional", "intent-required"];

/** The capabilities, beyond those adding a creation path, beside which the base-only configuration refuses to start: each carries the Commitments anchor. */
const BASE_ONLY_REFUSED: ProviderCapability[] = ["cross-org"];

/** The capabilities `layers` constructs beside, of `capabilities`. */
const startable = (layers: MissionLayers, capabilities: readonly ProviderCapability[]) =>
  layers === "base-only" ? capabilities.filter((c) => !BASE_ONLY_REFUSED.includes(c)) : [...capabilities];

/** The configurations that construct beside a capability adding a creation path, or a Progressive ceiling. */
const WITH_LAYERS: MissionLayers[] = ["intent-optional", "intent-required"];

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

/** Withheld: no Mission member, and still the record endpoint. */
function expectWithheld(meta: Record<string, unknown>, label = ""): void {
  for (const member of ALL_MEMBERS) expect(meta, `${label} ${member}`).not.toHaveProperty(member);
  expect(meta.mission_record_endpoint).toBe(`${meta.issuer as string}/missions`);
}

/** Exactly `members` among the Mission members, each `true`, and the record endpoint. */
function expectExactly(meta: Record<string, unknown>, members: readonly string[], label = ""): void {
  expect(ALL_MEMBERS.filter((m) => meta[m] !== undefined).sort(), label).toEqual([...members].sort());
  for (const member of members) expect(meta[member], `${label} ${member}`).toBe(true);
  expect(meta.mission_record_endpoint).toBe(`${meta.issuer as string}/missions`);
}

/** The options selecting `layers`; the default selects `intent-required`. */
const layered = (layers: MissionLayers, extra: Record<string, unknown> = {}) =>
  layers === "intent-required" ? extra : { missionLayers: layers, ...extra };

describe("each deployment row's members on the Mission Record configuration (@spec mission-base#metadata, binding-profile#conformance, #2095, D1415)", { timeout: 30_000 }, () => {
  it("base only: mission_supported and the record endpoint, and no layer or profile member, with no optional capability and with the issuance-only set (@spec mission-base#metadata, #2095, D1415)", async () => {
    expect([...ISSUANCE_ONLY, ...MISSION_BASE_ONLY_VERIFIED_CAPABILITIES].sort()).toEqual([...MISSION_BASE_VERIFIED_CAPABILITIES].sort());
    for (const capabilities of [[], ISSUANCE_ONLY]) {
      expectExactly(await metadata([...capabilities], layered("base-only")), ["mission_supported"], String(capabilities));
    }
  });

  it("the checked-in advertisement gate claims a ledger capability for every capability verified for the advertisement, and for no other, Token Exchange's among them (reference-claims.json, scripts/check-advertisement-gate.mjs, D1438)", () => {
    const claims = JSON.parse(readFileSync(new URL("../../../../reference-claims.json", import.meta.url), "utf8")) as {
      verified_capabilities: Record<string, string>;
    };
    expect(Object.keys(claims.verified_capabilities).sort()).toEqual([...MISSION_BASE_VERIFIED_CAPABILITIES].sort());
    expect(claims.verified_capabilities["token-exchange"]).toBe("base.token-exchange");
  });

  it("base only beside Token Exchange alone: mission_supported and the exchange grant, and no layer or profile member; the layered configurations withhold every layer member beside it, and a profile defining an exchange token type withholds every member (@spec mission-base#metadata, mission-base#exchange, mission-base#exchange-types, Stage 3 W1a RC6, D1424)", async () => {
    expect(MISSION_BASE_VERIFIED_CAPABILITIES).toContain("token-exchange");
    expect(OPT_IN_PROVIDER_CAPABILITIES).toContain("token-exchange");
    const exchangeOnly: ProviderCapability[] = [...ISSUANCE_ONLY, "token-exchange"];
    const baseOnly = await metadata(exchangeOnly, layered("base-only"));
    expectExactly(baseOnly, ["mission_supported"]);
    expect(baseOnly.grant_types_supported).toContain(TOKEN_EXCHANGE_GRANT_TYPE);
    // Without it the same configuration offers no exchange at all.
    const withoutExchange = await metadata(ISSUANCE_ONLY, layered("base-only"));
    expectExactly(withoutExchange, ["mission_supported"]);
    expect(withoutExchange.grant_types_supported).not.toContain(TOKEN_EXCHANGE_GRANT_TYPE);
    // Intent optional: the base member alone; Intent required: nothing.
    expectExactly(await metadata(exchangeOnly, layered("intent-optional")), ["mission_supported"], "intent-optional");
    expectWithheld(await metadata(exchangeOnly, layered("intent-required")), "intent-required");
    // Each capability defining an exchange token type withholds every member,
    // beside Token Exchange alone or without it, wherever it starts.
    expect([...EXCHANGE_TOKEN_TYPE_CAPABILITIES].sort()).toEqual(["child-delegation", "continuation", "cross-org", "delegation", "templates"]);
    for (const capability of EXCHANGE_TOKEN_TYPE_CAPABILITIES) {
      for (const layers of LAYERS) {
        for (const beside of [exchangeOnly, ISSUANCE_ONLY]) {
          const set = [...beside, capability];
          if (startable(layers, [capability]).length === 0) continue;
          if (layers === "base-only" && APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES.includes(capability)) continue;
          expectWithheld(await metadata(set, layered(layers)), `${layers} ${set.join(",")}`);
        }
      }
    }
  });

  it("base with optional Intent: mission_supported with mission_intent_supported, the Approval Ceremony, Commitments and Derivation, and no Binding Profile member, which would apply to every Mission (@spec mission-base#metadata, intent#metadata, binding-profile#conformance, #2095, D1415)", async () => {
    for (const capabilities of [[], ISSUANCE_ONLY]) {
      expectExactly(
        await metadata([...capabilities], layered("intent-optional")),
        ["mission_supported", "mission_derivation_supported", ...PROFILE_REQUIRES],
        String(capabilities),
      );
    }
  });

  it("Intent required for every Mission, where a headless approval service may decide: mission_intent_supported with Commitments and Derivation, and neither mission_supported nor the Approval Ceremony nor the Binding Profile member (@spec mission-base#metadata, intent#metadata, #2095, D1415)", async () => {
    expectExactly(
      await metadata(ISSUANCE_ONLY, { allowHeadlessAdjudication: true }),
      ["mission_intent_supported", "mission_commitments_supported", "mission_derivation_supported"],
    );
  });

  it("Binding Profile required for every Mission: mission_binding_profile_supported with the three layers it requires and Derivation, and not mission_supported, with no optional capability and with the issuance-only set (@spec binding-profile#conformance, mission-base#metadata, #2095, D1415)", async () => {
    for (const capabilities of [[], ISSUANCE_ONLY]) {
      expectExactly(
        await metadata([...capabilities]),
        ["mission_binding_profile_supported", "mission_derivation_supported", ...PROFILE_REQUIRES],
        String(capabilities),
      );
    }
  });
});

describe("each configuration's members are withheld where their rows are not verified (@spec mission-base#metadata, #2095, D1415)", { timeout: 120_000 }, () => {
  it("is withheld, with every layer member, where template dispatch, child creation, Expansion, device authorization or Deferred Mission Approval adds another creation path, and the record endpoint is still advertised; the base-only configuration, which implements no Mission Intent, refuses to start beside them", async () => {
    expect(BUILT_ALONE.length).toBe(5);
    for (const capability of BUILT_ALONE) {
      for (const layers of WITH_LAYERS) {
        expectWithheld(await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])], layered(layers)), `${layers} ${capability}`);
      }
      await expect(metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])], layered("base-only"))).rejects.toThrow(
        /base-only implements no Mission Intent/,
      );
    }
  });

  it("is withheld, with every layer member, where the approval page offers a Progressive ceiling, and the record endpoint is still advertised; the base-only configuration refuses to start with one", async () => {
    for (const layers of WITH_LAYERS) expectWithheld(await metadata(ISSUANCE_ONLY, layered(layers, PROGRESSIVE)), layers);
    await expect(metadata(ISSUANCE_ONLY, layered("base-only", PROGRESSIVE))).rejects.toThrow(/offers no Progressive ceiling/);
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
      for (const layers of LAYERS) {
        expectWithheld(await metadata([...capabilities], layered(layers, { authorityDependency: { declaration, resolver } })), layers);
      }
    }
  });

  it("is withheld, with every layer member, beside each capability that adds no creation path but whose base rows this server does not verify, and the record endpoint is still advertised", async () => {
    expect(UNVERIFIED.length).toBeGreaterThan(0);
    for (const capability of UNVERIFIED) {
      for (const layers of LAYERS) {
        if (startable(layers, [capability]).length === 0) continue;
        expectWithheld(await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])], layered(layers)), `${layers} ${capability}`);
      }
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
    /** Each configuration's own advertisement, where it is not withheld. */
    const advertised: Record<MissionLayers, string> = {
      "base-only": "mission_supported",
      "intent-optional": "mission_supported",
      "intent-required": "mission_binding_profile_supported",
    };
    for (const layers of LAYERS) {
      for (const capabilities of [[], ISSUANCE_ONLY]) {
        const none = { testClients: [client(["authorization_code"])], ...policy(["mission:read", "mission:end"]) };
        expectWithheld(await metadata([...capabilities], layered(layers, none)), layers);
        const refresh = { testClients: [client(["authorization_code", "refresh_token"])], ...policy(["mission:read", "mission:end"]) };
        expect((await metadata([...capabilities], layered(layers, refresh)))[advertised[layers]], layers).toBe(true);
        // Confidential client authentication alone, a policy to read, or a
        // policy to end that states no exclusive control, gives no client the none form.
        for (const scopes of [undefined, ["mission:read"] as ("mission:read" | "mission:end")[]]) {
          const refused = { testClients: [client(["authorization_code"])], ...policy(scopes) };
          expect((await metadata([...capabilities], layered(layers, refused)))[advertised[layers]], `${layers} ${String(scopes)}`).toBe(true);
        }
        const endOnly = { testClients: [client(["authorization_code"])], ...policy(["mission:read", "mission:end"], false) };
        expect((await metadata([...capabilities], layered(layers, endOnly)))[advertised[layers]], layers).toBe(true);
      }
    }
  });

  it("no assembly advertises the Binding Profile member beside mission_supported or without the three layers it requires, and none outside the Mission Record configuration advertises any Mission member (@spec binding-profile#conformance, mission-base#metadata, #2095, D1415)", async () => {
    const assemblies: Record<string, unknown>[] = [];
    for (const layers of LAYERS) {
      assemblies.push(
        await metadata([], layered(layers)),
        await metadata(ISSUANCE_ONLY, layered(layers, { allowHeadlessAdjudication: true })),
        await metadata([...ISSUANCE_ONLY, ...startable(layers, UNVERIFIED)], layered(layers)),
      );
    }
    for (const layers of WITH_LAYERS) {
      assemblies.push(
        await metadata(ISSUANCE_ONLY, layered(layers, PROGRESSIVE)),
        await metadata([...ISSUANCE_ONLY, "device-authorization"], layered(layers)),
        await metadata([...ISSUANCE_ONLY, "templates"], layered(layers, { allowHeadlessAdjudication: true })),
        await metadata([...ISSUANCE_ONLY, ...OTHERS], layered(layers)),
      );
    }
    for (const meta of assemblies) {
      if (meta.mission_binding_profile_supported === true) {
        expect(meta).not.toHaveProperty("mission_supported");
        for (const member of PROFILE_REQUIRES) expect(meta[member], member).toBe(true);
      }
    }
    expect(assemblies.some((meta) => meta.mission_binding_profile_supported === true)).toBe(true);
    const outside = await metadata(ISSUANCE_ONLY, {}, false);
    for (const member of ALL_MEMBERS) expect(outside).not.toHaveProperty(member);
  });

  it("the base-only configuration refuses to start beside a cross-organization chain or Join Assertions, each of which carries the Commitments anchor authority_hash (@spec commitments#disclosure, mission-base#disclosure, #2095, D1417)", async () => {
    await expect(metadata([...ISSUANCE_ONLY, "cross-org"], layered("base-only"))).rejects.toThrow(/cross-organization chain carries/);
    await expect(metadata(ISSUANCE_ONLY, layered("base-only", { joinAssertions: {} }))).rejects.toThrow(/a Join Assertion carries/);
  });

  it("refuses to start a configuration that accepts base-only requests without the Mission Record endpoint, or beside direct approval recording, whose record commits an intent anchor (@spec mission-base#requesting, #2095, D1415)", async () => {
    for (const layers of ["base-only", "intent-optional"] as const) {
      await expect(metadata(ISSUANCE_ONLY, { missionLayers: layers }, false)).rejects.toThrow(/needs missionRecords/);
      await expect(metadata(ISSUANCE_ONLY, layered(layers, { directApprovalRecording: true }))).rejects.toThrow(
        /directApprovalRecording cannot be combined with base-only Mission requests/,
      );
    }
  });
});
