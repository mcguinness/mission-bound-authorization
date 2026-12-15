/**
 * @spec cross-domain#origin-principal-mapping, #origin-principal-continuity,
 * #dual-axis (#539)
 *
 * Dedicated RAS unit coverage for the dual-axis origin-principal mapping and
 * entitlement check at ID-JAG redemption: co-resolution of the grant's own
 * `(iss, sub)` against its carried `mission.subject`, mapping-table ambiguity/
 * disablement/staleness, current entitlement of the resolved local principal,
 * and the continuation-profile carve-out (its own already-resolved,
 * per-audience `sub`, mapping/co-resolution skipped, entitlement still run).
 * Mints raw ID-JAG JWTs directly (not via `issueCrossDomainGrant`) so each
 * scenario can construct exactly the grant shape under test.
 */

import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { type AuthorityEntry, type LocalMappingPolicy, type LocalPrincipalMapping } from "@mission/core";
import { ID_JAG_TYP, ResourceAuthorizationServer, type RasConfig } from "../src/index.js";
import { FAR_EXPIRES_AT, FIXTURE_EXPIRES_AT, daysAfter } from "./relative-expiry.helper.js";

const AS_ISS = "https://as.example.test";
const RAS_ISS = "https://ras.example.test";
const IDP_ISS = "https://idp.example.test"; // mission.subject's own issuer, distinct from AS_ISS
const AUDIENCE = "https://saas.example.test/mcp";
const DEFAULT_CEILING: AuthorityEntry[] = [
  { type: "mission_resource_access", resource: AUDIENCE, actions: ["invoices.read", "journal-entries.write"] },
  { type: "mission_resource_access", resource: "https://other.example.test/mcp", actions: ["reports.read"] },
];
const GRANT_SUB = "svc-acct-42"; // the grant's own top-level `sub`
const IDP_SUB = "alice"; // mission.subject.sub
const LOCAL_SUB = "local-alice";
const REGISTERED_CLIENT_ID = "ledgercloud-redeemer";

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };

let asKeys: Keys;
let rasKeys: Keys;
let clientKeys: Keys;
let clientJkt: string;

const FAR_PAST = "2020-01-01T00:00:00Z";
const FAR_FUTURE = FAR_EXPIRES_AT;

function mappingEntry(overrides: Partial<LocalPrincipalMapping> & { origin: LocalPrincipalMapping["origin"] }): LocalPrincipalMapping {
  return {
    local_sub: LOCAL_SUB,
    observed_at: FAR_PAST,
    valid_until: FAR_FUTURE,
    ...overrides,
  };
}

/** The base co-resolving mapping table: both origin identities -> LOCAL_SUB. */
function basePolicy(entries?: LocalPrincipalMapping[]): LocalMappingPolicy {
  return {
    id: "test-map",
    version: "v1",
    entries: entries ?? [
      mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB } }),
      mappingEntry({ origin: { iss: IDP_ISS, sub: IDP_SUB } }),
    ],
  };
}

interface GrantOverrides {
  iss?: string | null; // null = omit entirely, "" = present but empty (malformed)
  sub?: string | null; // null = omit entirely, "" = present but empty (malformed)
  missionSubject?: { iss: string; sub: string } | null; // null = omit entirely
  missionId?: string | null; // null = omit entirely, "" = present but empty (malformed)
  /** An `authority_hash` the issuer wrongly carries; absent by default, as the issuer sends none. */
  missionAuthorityHash?: string;
  identityContinuationHandle?: string;
  /** The Mission's `expires_at`; every grant carries one by default, null omits it. */
  missionExpiresAt?: string | null;
  exp?: number; // absolute epoch seconds
  /** The delegated set the grant carries; defaults to one covered entry. */
  authorizationDetails?: unknown;
  /**
   * The grant's client_id: the client's registration at this RAS (ID-JAG -04
   * Section 3.1). Defaults to REGISTERED_CLIENT_ID; null omits the claim.
   */
  clientId?: string | null;
  /** The grant's sender-constraint; defaults to the client's key, null omits it (a bearer grant). */
  cnf?: { jkt: string } | null;
}

/** A JWT's payload, read without verification. */
const payloadOf = (jwt: string) => JSON.parse(Buffer.from(jwt.split(".")[1] as string, "base64url").toString());

async function mintGrant(overrides: GrantOverrides = {}): Promise<string> {
  const nowS = Math.floor(Date.now() / 1000);
  const mission: Record<string, unknown> = { issuer: AS_ISS };
  if (overrides.missionId !== null) mission.id = overrides.missionId ?? "mission-1";
  if (overrides.missionAuthorityHash !== undefined) mission.authority_hash = overrides.missionAuthorityHash;
  if (overrides.missionSubject !== null) {
    mission.subject = overrides.missionSubject ?? { iss: IDP_ISS, sub: IDP_SUB };
  }
  if (overrides.missionExpiresAt !== null) {
    mission.expires_at = overrides.missionExpiresAt ?? new Date(Date.now() + 86_400_000).toISOString();
  }
  const payload: Record<string, unknown> = {
    mission,
    authorization_details: overrides.authorizationDetails ?? [DEFAULT_CEILING[0]],
    ...(overrides.cnf !== null ? { cnf: overrides.cnf ?? { jkt: clientJkt } } : {}),
    ...(overrides.sub !== null ? { sub: overrides.sub ?? GRANT_SUB } : {}),
    ...(overrides.clientId !== null ? { client_id: overrides.clientId ?? REGISTERED_CLIENT_ID } : {}),
    ...(overrides.identityContinuationHandle !== undefined
      ? { identity_continuation_handle: overrides.identityContinuationHandle }
      : {}),
  };
  let signer = new SignJWT(payload).setProtectedHeader({ alg: "ES256", kid: "as-token", typ: ID_JAG_TYP });
  if (overrides.iss !== null) signer = signer.setIssuer(overrides.iss ?? AS_ISS);
  return signer
    .setAudience(RAS_ISS)
    .setIssuedAt(nowS)
    .setExpirationTime(overrides.exp ?? nowS + 300)
    .setJti(`jag_${Math.random().toString(36).slice(2)}`)
    .sign(asKeys.privateKey);
}

beforeAll(async () => {
  asKeys = await generateKeyPair("ES256", { extractable: true });
  rasKeys = await generateKeyPair("ES256", { extractable: true });
  clientKeys = await generateKeyPair("ES256", { extractable: true });
  clientJkt = await calculateJwkThumbprint(await exportJWK(clientKeys.publicKey));
});

/**
 * @spec resource-access#resource-access-type (#1266): this harness's
 * deployment policy, the keys its destination resource enforces. The RAS
 * drops whole a constrained entry for a resource it has no such knowledge
 * of, so a harness whose grants carry `max_amount` declares it here.
 */
const HARNESS_CONSTRAINTS_SUPPORTED: Readonly<Record<string, readonly string[]>> = {
  [AUDIENCE]: ["max_amount", "vendors"],
};

async function ras(config: Partial<RasConfig> = {}): Promise<ResourceAuthorizationServer> {
  return new ResourceAuthorizationServer(await rasConfig(config));
}

/** The harness configuration, with `config` applied over it. */
async function rasConfig(config: Partial<RasConfig> = {}): Promise<RasConfig> {
  const asPub = { ...(await exportJWK(asKeys.publicKey)), kid: "as-token", alg: "ES256" };
  return {
    localCeiling: DEFAULT_CEILING,
    localPolicyVersion: "test-local-policy-1",
    issuer: RAS_ISS,
    trustedIssuers: { [AS_ISS]: { keys: [asPub as never] } },
    signKey: rasKeys.privateKey,
    authorizeRelease: () => true,
    signKid: "ras-token",
    localTokenAudience: AUDIENCE,
    registeredClients: { [clientJkt]: REGISTERED_CLIENT_ID },
    mapping: basePolicy(),
    entitlement: { resolve: async () => ({ entitled: true, observed_at: new Date().toISOString() }) },
    entitlementStalenessBoundSeconds: 300,
    resourceConstraintsSupported: HARNESS_CONSTRAINTS_SUPPORTED,
    ...config,
  };
}

it("orders RAS release after entitlement and signing without consuming a refused grant", async () => {
  let active = true;
  let revoke = true;
  const server = await ras({
    entitlement: { resolve: async () => {
      if (revoke) active = false;
      return { entitled: true, observed_at: new Date().toISOString() };
    } },
    authorizeRelease: (issuer, id) => active && issuer === AS_ISS && id === "mission-1",
  });
  const grant = await mintGrant();
  await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  active = true;
  revoke = false;
  await expect(server.redeem(grant, clientJkt)).resolves.toHaveProperty("access_token");
});

describe("RAS grant client_id match (@spec cross-domain#validation-at-resource-as, #1166, D510; ID-JAG -04 Section 4.4.1)", () => {
  const clientIdOf = (token: string) =>
    JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString()).client_id as string;

  it("a mismatched redemption is invalid_grant and does not consume the grant; the same grant redeems once the registration it names is the authenticated client", async () => {
    const server = await ras();
    const grant = await mintGrant({ clientId: "ap-agent" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
    // Equal-string registration: the destination registers the client under the
    // same identifier its home AS uses, which is not a conflict.
    server.registerClient(clientJkt, "ap-agent");
    const result = await server.redeem(grant, clientJkt);
    expect(clientIdOf(result.access_token)).toBe("ap-agent");
  });

  it("a grant with no client_id is invalid_grant", async () => {
    const server = await ras();
    await expect(server.redeem(await mintGrant({ clientId: null }), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("a distinct destination ID redeems: the grant names the registration here, and the local token carries it", async () => {
    const server = await ras();
    const result = await server.redeem(await mintGrant({ clientId: REGISTERED_CLIENT_ID }), clientJkt);
    expect(clientIdOf(result.access_token)).toBe(REGISTERED_CLIENT_ID);
    expect(REGISTERED_CLIENT_ID).not.toBe("ap-agent");
  });

  it("an equal-string registration redeems: the same identifier names the client in both domains", async () => {
    const server = await ras({ registeredClients: { [clientJkt]: "ap-agent" } });
    const result = await server.redeem(await mintGrant({ clientId: "ap-agent" }), clientJkt);
    expect(clientIdOf(result.access_token)).toBe("ap-agent");
  });
});

describe("RAS grant sender-constraint (@spec cross-domain#validation-at-resource-as, #2033)", () => {
  it("a grant bound to one key is invalid_grant for another key the same client registered, and still redeems for its bound key", async () => {
    const otherKeys = await generateKeyPair("ES256", { extractable: true });
    const otherJkt = await calculateJwkThumbprint(await exportJWK(otherKeys.publicKey));
    // Both keys authenticate the same registration, so only the grant's
    // sender-constraint can tell them apart.
    const server = await ras({ registeredClients: { [clientJkt]: REGISTERED_CLIENT_ID, [otherJkt]: REGISTERED_CLIENT_ID } });
    const grant = await mintGrant();
    await expect(server.redeem(grant, otherJkt)).rejects.toMatchObject({ code: "invalid_grant" });
    const result = await server.redeem(grant, clientJkt);
    expect(result.access_token).toBeTruthy();
  });

  it("a bearer grant, carrying no cnf, is invalid_grant and yields no local token", async () => {
    const server = await ras();
    await expect(server.redeem(await mintGrant({ cnf: null }), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });
});

describe("RAS local ceiling (@spec cross-domain#validation-at-resource-as, #762)", () => {
  const delegated: AuthorityEntry = {
    type: "mission_resource_access", resource: AUDIENCE,
    actions: ["invoices.read", "journal-entries.write"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" } },
  };
  const details = (token: string) => JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString()).authorization_details;

  it("a covering ceiling preserves the delegated entry byte-identically", async () => {
    const server = await ras();
    const result = await server.redeem(await mintGrant({ authorizationDetails: [delegated] }), clientJkt);
    expect(details(result.access_token)).toEqual([delegated]);
  });

  it("a local resource ceiling drops the other resource", async () => {
    const server = await ras({ localCeiling: [DEFAULT_CEILING[0]!] });
    const result = await server.redeem(await mintGrant({ authorizationDetails: DEFAULT_CEILING }), clientJkt);
    expect(details(result.access_token)).toEqual([DEFAULT_CEILING[0]]);
  });

  it("narrows one multi-action entry to the surviving action without dropping its constraints", async () => {
    const server = await ras({ localCeiling: [{ ...delegated, actions: ["invoices.read"] }] });
    const result = await server.redeem(await mintGrant({ authorizationDetails: [delegated] }), clientJkt);
    expect(details(result.access_token)).toEqual([{ ...delegated, actions: ["invoices.read"] }]);
  });

  it("a split ceiling covers each retained action without requiring one entry to cover both", async () => {
    const server = await ras({ localCeiling: delegated.actions.map(action => ({ ...delegated, actions: [action] })) });
    const result = await server.redeem(await mintGrant({ authorizationDetails: [delegated] }), clientJkt);
    expect(details(result.access_token)).toEqual([delegated]);
  });

  it("a lower amount ceiling drops the too-broad entry rather than removing its restriction", async () => {
    const server = await ras({ localCeiling: [{ ...delegated, constraints: { max_amount: { amount: "100.00", currency: "USD" } } }, DEFAULT_CEILING[1]!] });
    const result = await server.redeem(await mintGrant({ authorizationDetails: [delegated, DEFAULT_CEILING[1]] }), clientJkt);
    expect(details(result.access_token)).toEqual([DEFAULT_CEILING[1]]);
  });

  it("an empty intersection refuses without consuming the grant, which remains redeemable after a policy change", async () => {
    const ceiling = [DEFAULT_CEILING[1]!];
    const server = await ras({ localCeiling: ceiling });
    const grant = await mintGrant({ authorizationDetails: [delegated] });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
    ceiling.splice(0, ceiling.length, DEFAULT_CEILING[0]!);
    const result = await server.redeem(grant, clientJkt);
    expect(details(result.access_token)).toEqual([delegated]);
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("a binding-free ceiling preserves issuer bindings only for retained actions", async () => {
    const bindings = delegated.actions.map(action => ({ action, tool_id: action, source_uri: "https://catalog.test", source_digest: "sha-256:" + Buffer.alloc(32).toString("base64url"), operation_ref: action }));
    const server = await ras({ localCeiling: [{ ...delegated, actions: ["invoices.read"] }] });
    const result = await server.redeem(await mintGrant({ authorizationDetails: [{ ...delegated, capability_sources: bindings }] }), clientJkt);
    expect(details(result.access_token)).toEqual([{ ...delegated, actions: ["invoices.read"], capability_sources: [bindings[0]] }]);
  });

  it("a continuation grant is narrowed by the same destination policy", async () => {
    const server = await ras({ localCeiling: [{ ...delegated, actions: ["invoices.read"] }] });
    const result = await server.redeem(await mintGrant({ authorizationDetails: [delegated], identityContinuationHandle: "ich-762", sub: "aud-local-sub" }), clientJkt);
    expect(details(result.access_token)).toEqual([{ ...delegated, actions: ["invoices.read"] }]);
  });

  it("entitlement then ceiling compose to an empty-set refusal", async () => {
    const server = await ras({
      localCeiling: [{ ...delegated, actions: ["journal-entries.write"] }],
      entitlement: { resolve: async () => ({ entitled: true, observed_at: new Date().toISOString(), authority: [{ resource: AUDIENCE, actions: ["invoices.read"] }] }) },
    });
    await expect(server.redeem(await mintGrant({ authorizationDetails: [delegated] }), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("malformed or unsupported grant authority refuses rather than minting verbatim", async () => {
    const server = await ras();
    for (const authority of [{}, [], [{ ...delegated, actions: "invoices.read" }], [{ ...delegated, constraints: { x_region: "unknown-constraint" } }]]) {
      await expect(server.redeem(await mintGrant({ authorizationDetails: authority }), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
    }
  });

  // @spec resource-access#entry-validation (#1278): trusted issuers are
  // configurable, so the RAS refuses a signed grant whose entry carries the
  // RFC 9396 locations field itself, by presence, rather than relying on the
  // originating AS. A covering ceiling would otherwise mint the entry verbatim.
  it("a signed grant whose entry carries locations, whatever its value, is refused, minting no local token", async () => {
    const server = await ras();
    for (const locations of [[AUDIENCE], [], null, "", { uri: AUDIENCE }]) {
      for (const authority of [[{ ...delegated, locations }], [DEFAULT_CEILING[1], { ...delegated, locations }]]) {
        await expect(server.redeem(await mintGrant({ authorizationDetails: authority }), clientJkt)).rejects.toMatchObject({
          code: "invalid_grant",
          message: "local policy check failed",
        });
      }
    }
  });

  // @spec mission#subset (#1399, D538): the same presence rule refuses a
  // signed grant whose entry carries any member outside the supported set,
  // which the local ceiling's comparison cannot decide.
  it("a signed grant whose entry carries an unsupported member is refused, minting no local token", async () => {
    const server = await ras();
    for (const invoice_ids of [["INV-7"], []]) {
      for (const authority of [[{ ...delegated, invoice_ids }], [DEFAULT_CEILING[1], { ...delegated, invoice_ids }]]) {
        await expect(server.redeem(await mintGrant({ authorizationDetails: authority }), clientJkt)).rejects.toMatchObject({
          code: "invalid_grant",
          message: "local policy check failed",
        });
      }
    }
  });

  // @spec resource-access#subset (#1377, D538, D684): likewise a signed grant
  // whose entry names an action family, which the local ceiling's literal
  // action comparison does not implement.
  it("a signed grant whose entry names an action family is refused, minting no local token (#1377)", async () => {
    const server = await ras();
    const family = { ...delegated, actions: [...delegated.actions, "invoices.*"] };
    for (const authority of [[family], [DEFAULT_CEILING[1], family]]) {
      await expect(server.redeem(await mintGrant({ authorizationDetails: authority }), clientJkt)).rejects.toMatchObject({
        code: "invalid_grant",
        message: "local policy check failed",
      });
    }
  });

  it("a grant without locations, or carrying capability_sources, still mints", async () => {
    const bindings = delegated.actions.map(action => ({ action, tool_id: action, source_uri: "https://catalog.test", source_digest: "sha-256:" + Buffer.alloc(32).toString("base64url"), operation_ref: action }));
    const server = await ras();
    for (const entry of [delegated, { ...delegated, capability_sources: bindings }]) {
      const result = await server.redeem(await mintGrant({ authorizationDetails: [entry] }), clientJkt);
      expect(details(result.access_token)).toEqual([entry]);
    }
  });

  // #787: `child_creation_policy` is an issuer-recorded reference that becomes a
  // child's approval-basis root_commitment, so the destination ceiling compares it
  // rather than stripping it: a declared reference binds, and the minted entry
  // keeps it alongside its retained-action provenance.
  const childPolicy = { id: "urn:policy:child-drawdown", version: "1", digest: `sha-256:${"A".repeat(43)}` };
  const withChildPolicy = (policy?: typeof childPolicy): AuthorityEntry => ({
    ...delegated,
    delegation: {
      max_depth: 1,
      children: { max_children: 2, ...(policy ? { child_creation_policy: policy } : {}) },
    },
  });

  it("a declared child-creation policy binds, and the mint preserves the reference with its retained-action provenance", async () => {
    const bindings = delegated.actions.map(action => ({ action, tool_id: action, source_uri: "https://catalog.test", source_digest: "sha-256:" + Buffer.alloc(32).toString("base64url"), operation_ref: action }));
    const server = await ras({ localCeiling: [{ ...withChildPolicy(childPolicy), actions: ["invoices.read"] }] });
    const result = await server.redeem(await mintGrant({ authorizationDetails: [{ ...withChildPolicy(childPolicy), capability_sources: bindings }] }), clientJkt);
    expect(details(result.access_token)).toEqual([{ ...withChildPolicy(childPolicy), actions: ["invoices.read"], capability_sources: [bindings[0]] }]);
  });

  it("a candidate retaining the children grant without the declared policy refuses before minting", async () => {
    const server = await ras({ localCeiling: [withChildPolicy(childPolicy)] });
    await expect(server.redeem(await mintGrant({ authorizationDetails: [withChildPolicy()] }), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("a candidate altering the declared policy reference refuses before minting", async () => {
    const server = await ras({ localCeiling: [withChildPolicy(childPolicy)] });
    await expect(server.redeem(await mintGrant({ authorizationDetails: [withChildPolicy({ ...childPolicy, digest: `sha-256:${"B".repeat(43)}` })] }), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("a ceiling declaring no children grant drops the entry carrying one, minting no child-creation authority", async () => {
    const server = await ras();
    const result = await server.redeem(await mintGrant({ authorizationDetails: [withChildPolicy(childPolicy), DEFAULT_CEILING[1]] }), clientJkt);
    expect(details(result.access_token)).toEqual([DEFAULT_CEILING[1]]);
  });

  it("absent, empty, malformed, or issuer-binding-bearing local configuration fails at startup", async () => {
    for (const localCeiling of [undefined, [], [{}], [{ ...delegated, capability_sources: [] }], [{ ...delegated, locations: [] }]]) {
      await expect(ras({ localCeiling } as unknown as Partial<RasConfig>)).rejects.toThrow("RAS local policy");
    }
    await expect(ras({ localPolicyVersion: "" })).rejects.toThrow("RAS local policy");
  });
});

describe("RAS co-resolution: base grant (@spec cross-domain#origin-principal-mapping)", () => {
  it("co-resolves the grant's own (iss, sub) and mission.subject to one local principal, mints it as sub, and preserves mission.subject unchanged", async () => {
    const server = await ras();
    const grant = await mintGrant();
    const { access_token } = await server.redeem(grant, clientJkt);
    const claims = JSON.parse(Buffer.from(access_token.split(".")[1] as string, "base64url").toString());
    expect(claims.sub).toBe(LOCAL_SUB);
    expect(claims.sub).not.toBe(GRANT_SUB); // never a blind copy of the grant's own sub
    expect(claims.mission.subject).toEqual({ iss: IDP_ISS, sub: IDP_SUB });
  });

  it("denies invalid_grant when the grant's own identity and mission.subject resolve to DIFFERENT local principals", async () => {
    const server = await ras({
      mapping: basePolicy([
        mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB }, local_sub: "local-one" }),
        mappingEntry({ origin: { iss: IDP_ISS, sub: IDP_SUB }, local_sub: "local-two" }),
      ]),
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when mission.subject is missing", async () => {
    const server = await ras();
    const grant = await mintGrant({ missionSubject: null });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when mission.subject is malformed (missing sub)", async () => {
    const server = await ras();
    const grant = await mintGrant({ missionSubject: { iss: IDP_ISS, sub: "" } });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when the grant's own top-level iss is missing, before any trust-anchor lookup or jwtVerify call", async () => {
    const server = await ras();
    const grant = await mintGrant({ iss: null });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({
      code: "invalid_grant",
      message: "grant missing or malformed iss",
    });
  });

  it("denies invalid_grant when the grant's own top-level iss is present but empty", async () => {
    const server = await ras();
    const grant = await mintGrant({ iss: "" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({
      code: "invalid_grant",
      message: "grant missing or malformed iss",
    });
  });

  it("denies invalid_grant when the grant's own sub is missing (never coerced to the literal string \"undefined\")", async () => {
    const server = await ras();
    const grant = await mintGrant({ sub: null });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when the grant's own sub is present but empty", async () => {
    const server = await ras();
    const grant = await mintGrant({ sub: "" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when mission.id is missing", async () => {
    const server = await ras();
    const grant = await mintGrant({ missionId: null });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when mission.id is present but empty", async () => {
    const server = await ras();
    const grant = await mintGrant({ missionId: "" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("redeems a grant whose Mission claim carries no authority_hash, and the local token carries none (@spec cross-domain#cross-domain-grant, commitments#disclosure, #2095)", async () => {
    const server = await ras();
    const grant = await mintGrant();
    expect(payloadOf(grant).mission).not.toHaveProperty("authority_hash");
    const { access_token } = await server.redeem(grant, clientJkt);
    expect(payloadOf(access_token).mission).toEqual(payloadOf(grant).mission);
  });

  it("relays no authority_hash a grant wrongly carries: the local token's Mission claim omits it and keeps every other member unchanged (@spec cross-domain#cross-domain-grant, commitments#disclosure, #2095)", async () => {
    const server = await ras();
    const grant = await mintGrant({ missionAuthorityHash: "sha-256:test" });
    const { authority_hash, ...rest } = payloadOf(grant).mission as Record<string, unknown>;
    expect(authority_hash).toBe("sha-256:test");
    const { access_token } = await server.redeem(grant, clientJkt);
    expect(payloadOf(access_token).mission).toEqual(rest);
  });

  it("denies invalid_grant on an ambiguous (duplicate) mapping entry for the same origin", async () => {
    const server = await ras({
      mapping: basePolicy([
        mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB }, local_sub: "dup-a" }),
        mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB }, local_sub: "dup-b" }),
        mappingEntry({ origin: { iss: IDP_ISS, sub: IDP_SUB } }),
      ]),
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant on a disabled mapping entry", async () => {
    const server = await ras({
      mapping: basePolicy([
        mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB }, disabled: true }),
        mappingEntry({ origin: { iss: IDP_ISS, sub: IDP_SUB } }),
      ]),
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant on a mapping stale beyond its own valid_until", async () => {
    const server = await ras({
      mapping: basePolicy([
        mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB }, valid_until: "2021-01-01T00:00:00Z" }),
        mappingEntry({ origin: { iss: IDP_ISS, sub: IDP_SUB } }),
      ]),
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant on a future-dated mapping observed_at", async () => {
    const server = await ras({
      mapping: basePolicy([
        mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB }, observed_at: daysAfter(FAR_EXPIRES_AT, 151) }),
        mappingEntry({ origin: { iss: IDP_ISS, sub: IDP_SUB } }),
      ]),
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant on a missing (zero-match) mapping", async () => {
    const server = await ras({ mapping: basePolicy([]) });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });
});

describe("RAS entitlement (@spec cross-domain#dual-axis)", () => {
  it("denies invalid_grant when the entitlement resolver returns undefined", async () => {
    const server = await ras({ entitlement: { resolve: async () => undefined } });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when entitled is false", async () => {
    const server = await ras({
      entitlement: { resolve: async () => ({ entitled: false, observed_at: new Date().toISOString() }) },
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when the entitlement observation is stale beyond entitlementStalenessBoundSeconds", async () => {
    const server = await ras({
      entitlement: {
        resolve: async () => ({ entitled: true, observed_at: new Date(Date.now() - 3_600_000).toISOString() }),
      },
      entitlementStalenessBoundSeconds: 60,
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when the entitlement resolver throws", async () => {
    const server = await ras({
      entitlement: {
        resolve: async () => {
          throw new Error("resolver unavailable");
        },
      },
    });
    const grant = await mintGrant();
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });
});

/**
 * @spec cross-domain#dual-axis (#744) — the OPTIONAL action- and
 * resource-scoped grain of the entitlement observation. The RAS mints the
 * intersection of the grant's delegated set and this authority, refusing
 * only when nothing survives.
 */
describe("RAS entitlement authority narrowing (@spec cross-domain#dual-axis, #744)", () => {
  const DELEGATED = [
    {
      type: "mission_resource_access",
      resource: AUDIENCE,
      actions: ["invoices.read", "journal-entries.write"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" } },
    },
    { type: "mission_resource_access", resource: "https://other.example.test/mcp", actions: ["reports.read"] },
  ];

  /** An entitlement observation carrying the action- and resource-scoped grain. */
  function entitledTo(authority: Array<{ resource: string; actions: string[] }>) {
    return { resolve: async () => ({ entitled: true, observed_at: new Date().toISOString(), authority }) };
  }

  /** The minted token's authorization_details claim. */
  function mintedDetails(accessToken: string): Array<Record<string, unknown>> {
    const claims = JSON.parse(Buffer.from(accessToken.split(".")[1] as string, "base64url").toString());
    return claims.authorization_details;
  }

  it("mints the delegated set verbatim when the observation carries no authority (audience-scoped grain)", async () => {
    const server = await ras();
    const { access_token } = await server.redeem(await mintGrant({ authorizationDetails: DELEGATED }), clientJkt);
    expect(mintedDetails(access_token)).toEqual(DELEGATED);
  });

  it("mints the delegated set unchanged when the entitlement authority covers every delegated action", async () => {
    const server = await ras({
      entitlement: entitledTo([
        { resource: AUDIENCE, actions: ["invoices.read", "journal-entries.write"] },
        { resource: "https://other.example.test/mcp", actions: ["reports.read"] },
      ]),
    });
    const { access_token } = await server.redeem(await mintGrant({ authorizationDetails: DELEGATED }), clientJkt);
    expect(mintedDetails(access_token)).toEqual(DELEGATED);
  });

  it("narrows the minted authorization_details to the entitled actions, keeping every other entry member", async () => {
    const server = await ras({ entitlement: entitledTo([{ resource: AUDIENCE, actions: ["invoices.read"] }]) });
    const { access_token } = await server.redeem(await mintGrant({ authorizationDetails: DELEGATED }), clientJkt);
    // The unentitled action is dropped from its entry, the unentitled
    // resource's entry disappears, and the constraints entitlement does not
    // own survive untouched.
    expect(mintedDetails(access_token)).toEqual([
      {
        type: "mission_resource_access",
        resource: AUDIENCE,
        actions: ["invoices.read"],
        constraints: { max_amount: { amount: "500.00", currency: "USD" } },
      },
    ]);
  });

  it("denies invalid_grant when the entitlement authority covers none of the delegated resources", async () => {
    const server = await ras({
      entitlement: entitledTo([{ resource: "https://unrelated.example.test/mcp", actions: ["invoices.read"] }]),
    });
    await expect(
      server.redeem(await mintGrant({ authorizationDetails: DELEGATED }), clientJkt),
    ).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant when the entitlement authority names the resource but no delegated action", async () => {
    const server = await ras({ entitlement: entitledTo([{ resource: AUDIENCE, actions: ["ledger:vendor.read"] }]) });
    await expect(
      server.redeem(await mintGrant({ authorizationDetails: DELEGATED }), clientJkt),
    ).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("matches the resource exactly: a prefix of the delegated resource entitles nothing (invalid_grant)", async () => {
    const server = await ras({
      entitlement: entitledTo([{ resource: "https://saas.example.test", actions: ["invoices.read"] }]),
    });
    await expect(
      server.redeem(await mintGrant({ authorizationDetails: DELEGATED }), clientJkt),
    ).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("narrows a continuation grant's delegated set the same way, since entitlement runs on every redemption", async () => {
    const server = await ras({ entitlement: entitledTo([{ resource: AUDIENCE, actions: ["invoices.read"] }]) });
    const grant = await mintGrant({ authorizationDetails: DELEGATED, identityContinuationHandle: "ich-1", sub: "aud-local-sub" });
    const { access_token } = await server.redeem(grant, clientJkt);
    expect(mintedDetails(access_token).map((e) => e.actions)).toEqual([["invoices.read"]]);
  });
});

describe("RAS expiry clamping (@spec cross-domain#dual-axis)", () => {
  it("clamps the minted token's exp to the mapping's own valid_until when tighter than the grant lease", async () => {
    const nowS = Math.floor(Date.now() / 1000);
    const tightValidUntil = new Date((nowS + 30) * 1000).toISOString();
    const server = await ras({
      mapping: basePolicy([
        mappingEntry({ origin: { iss: AS_ISS, sub: GRANT_SUB }, valid_until: tightValidUntil }),
        mappingEntry({ origin: { iss: IDP_ISS, sub: IDP_SUB }, valid_until: tightValidUntil }),
      ]),
      localTokenTtlSeconds: 120,
    });
    const grant = await mintGrant({ exp: nowS + 300 });
    const { access_token, expires_in } = await server.redeem(grant, clientJkt);
    const claims = JSON.parse(Buffer.from(access_token.split(".")[1] as string, "base64url").toString());
    expect(expires_in).toBeLessThanOrEqual(31);
    expect(claims.exp).toBeLessThanOrEqual(Math.floor(Date.parse(tightValidUntil) / 1000));
  });

  it("clamps the minted token's exp to the entitlement observation's freshness horizon when tighter", async () => {
    const nowS = Math.floor(Date.now() / 1000);
    const observedAt = new Date().toISOString();
    const server = await ras({
      entitlement: { resolve: async () => ({ entitled: true, observed_at: observedAt }) },
      entitlementStalenessBoundSeconds: 20,
      localTokenTtlSeconds: 120,
    });
    const grant = await mintGrant({ exp: nowS + 300 });
    const { access_token } = await server.redeem(grant, clientJkt);
    const claims = JSON.parse(Buffer.from(access_token.split(".")[1] as string, "base64url").toString());
    expect(claims.exp).toBeLessThanOrEqual(Math.floor(Date.parse(observedAt) / 1000) + 20);
  });
});

describe("RAS continuation carve-out (@spec id-continuation-assertion)", () => {
  it("skips mapping/co-resolution for a continuation grant and mints its own already-resolved sub, but still enforces entitlement", async () => {
    const continuationSub = "acct_deterministic123";
    const server = await ras({ mapping: basePolicy([]) }); // empty: would deny any base-grant lookup
    const grant = await mintGrant({ sub: continuationSub, identityContinuationHandle: "handle-1" });
    const { access_token } = await server.redeem(grant, clientJkt);
    const claims = JSON.parse(Buffer.from(access_token.split(".")[1] as string, "base64url").toString());
    expect(claims.sub).toBe(continuationSub);
  });

  it("still denies invalid_grant for a continuation grant when entitlement fails", async () => {
    const server = await ras({
      mapping: basePolicy([]),
      entitlement: { resolve: async () => ({ entitled: false, observed_at: new Date().toISOString() }) },
    });
    const grant = await mintGrant({ sub: "acct_deterministic456", identityContinuationHandle: "handle-2" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant for a continuation grant when sub is missing (never coerced to the literal string \"undefined\")", async () => {
    const server = await ras({ mapping: basePolicy([]) });
    const grant = await mintGrant({ sub: null, identityContinuationHandle: "handle-3" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("denies invalid_grant for a continuation grant when sub is present but empty", async () => {
    const server = await ras({ mapping: basePolicy([]) });
    const grant = await mintGrant({ sub: "", identityContinuationHandle: "handle-4" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });
});

describe("RAS continuation grant carries the Mission's expiry (@spec continuation#transport-ica, #1589)", () => {
  it("denies invalid_grant for a continuation grant whose mission claim lacks expires_at", async () => {
    const server = await ras({ mapping: basePolicy([]) });
    const grant = await mintGrant({ sub: "acct_noexpiry", identityContinuationHandle: "handle-exp-1", missionExpiresAt: null });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({
      code: "invalid_grant",
      message: "grant mission claim missing or malformed expires_at",
    });
  });

  it("denies invalid_grant for a continuation grant whose mission.expires_at is not a date-time", async () => {
    const server = await ras({ mapping: basePolicy([]) });
    const grant = await mintGrant({ sub: "acct_badexpiry", identityContinuationHandle: "handle-exp-2", missionExpiresAt: "not-a-date" });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({
      code: "invalid_grant",
      message: "grant mission claim missing or malformed expires_at",
    });
  });

  // Values `Date.parse` accepts that are not RFC 3339 date-times: a date only, no
  // timezone, and a day past the month's end.
  for (const [label, value] of [
    ["a date-only value", "2027-01-01"],
    ["a date-time without a timezone", "2027-01-01T00:00:00"],
    ["an impossible date", "2027-02-30T00:00:00Z"],
  ] as const) {
    it(`denies invalid_grant for a continuation grant whose mission.expires_at is ${label}`, async () => {
      const server = await ras({ mapping: basePolicy([]) });
      const grant = await mintGrant({ sub: "acct_strictexpiry", identityContinuationHandle: `handle-${value}`, missionExpiresAt: value });
      await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({
        code: "invalid_grant",
        message: "grant mission claim missing or malformed expires_at",
      });
    });
  }

  it("preserves the Mission's expires_at on the local token it mints from a continuation grant", async () => {
    const server = await ras({ mapping: basePolicy([]) });
    const expiresAt = FIXTURE_EXPIRES_AT;
    const grant = await mintGrant({ sub: "acct_keepexpiry", identityContinuationHandle: "handle-exp-3", missionExpiresAt: expiresAt });
    const { access_token } = await server.redeem(grant, clientJkt);
    const claims = JSON.parse(Buffer.from(access_token.split(".")[1] as string, "base64url").toString());
    expect(claims.mission.expires_at).toBe(expiresAt);
  });

});

describe("RAS grant carries the Mission's expiry (@spec cross-domain#validation-at-resource-as, #1630)", () => {
  const MISSING_OR_MALFORMED = { code: "invalid_grant", message: "grant mission claim missing or malformed expires_at" };
  const ELAPSED = { code: "invalid_grant", message: "grant mission claim expires_at has elapsed" };
  const claimsOf = (jwt: string) => JSON.parse(Buffer.from(jwt.split(".")[1] as string, "base64url").toString());

  it("denies invalid_grant for a base grant whose mission claim lacks expires_at", async () => {
    const server = await ras();
    const grant = await mintGrant({ missionExpiresAt: null });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject(MISSING_OR_MALFORMED);
  });

  // Not a date-time at all, then values `Date.parse` accepts that are not RFC
  // 3339 date-times: a date only, no timezone, and a day past the month's end.
  for (const [label, value] of [
    ["not a date-time", "not-a-date"],
    ["a date-only value", "2027-01-01"],
    ["a date-time without a timezone", "2027-01-01T00:00:00"],
    ["an impossible date", "2027-02-30T00:00:00Z"],
  ] as const) {
    it(`denies invalid_grant for a base grant whose mission.expires_at is ${label}`, async () => {
      const server = await ras();
      const grant = await mintGrant({ missionExpiresAt: value });
      await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject(MISSING_OR_MALFORMED);
    });
  }

  it("denies invalid_grant for a grant whose mission.expires_at has elapsed while its own exp has not, without consuming its one-time jti", async () => {
    const fixedNowS = Math.floor(Date.now() / 1000);
    let nowS = fixedNowS;
    const server = await ras({ now: () => new Date(nowS * 1000) });
    // A misissued grant: its own exp is 300 s away, but the Mission it names
    // expired one second ago. Only the Mission's expiry refuses it.
    const elapsed = await mintGrant({ exp: fixedNowS + 300, missionExpiresAt: new Date((fixedNowS - 1) * 1000).toISOString() });
    await expect(server.redeem(elapsed, clientJkt)).rejects.toMatchObject(ELAPSED);
    // At the very second it names, the Mission has expired too.
    const atNow = await mintGrant({ exp: fixedNowS + 300, missionExpiresAt: new Date(fixedNowS * 1000).toISOString() });
    await expect(server.redeem(atNow, clientJkt)).rejects.toMatchObject(ELAPSED);
    // One second earlier it was still live, and the refusal had not burned the
    // grant's one-time jti, so the same grant redeems then.
    nowS = fixedNowS - 1;
    const { access_token } = await server.redeem(atNow, clientJkt);
    expect(claimsOf(access_token).mission.expires_at).toBe(new Date(fixedNowS * 1000).toISOString());
  });

  // T is a whole second a minute ahead of the real clock, so the signature
  // check's own exp test (real clock) never interferes; only the RAS clock moves.
  const aheadSecond = () => Math.floor(Date.now() / 1000) + 60;

  it("redeems a grant whose mission.expires_at is still ahead within the current second: now T+0.100, grant exp T+0.800, expires_at T+0.900", async () => {
    const T = aheadSecond();
    const server = await ras({ now: () => new Date(T * 1000 + 100) });
    const expiresAt = new Date(T * 1000 + 900).toISOString();
    const grant = await mintGrant({ exp: T + 0.8, missionExpiresAt: expiresAt });
    const { access_token } = await server.redeem(grant, clientJkt);
    const local = claimsOf(access_token);
    expect(local.mission.expires_at).toBe(expiresAt);
    expect(local.exp).toBeLessThanOrEqual(T + 0.8);
  });

  it("refuses a mission.expires_at reached or passed within the current second, and the same grant redeems a millisecond before it", async () => {
    const T = aheadSecond();
    let nowMs = T * 1000 + 900;
    const server = await ras({ now: () => new Date(nowMs) });
    const grant = await mintGrant({ exp: T + 300, missionExpiresAt: new Date(T * 1000 + 900).toISOString() });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject(ELAPSED);
    nowMs = T * 1000 + 950;
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject(ELAPSED);
    nowMs = T * 1000 + 899;
    const { access_token } = await server.redeem(grant, clientJkt);
    expect(claimsOf(access_token).mission.expires_at).toBe(new Date(T * 1000 + 900).toISOString());
  });

  it("preserves the Mission's expires_at unchanged on the local token it mints from a base grant, never substituting the grant's exp", async () => {
    const server = await ras();
    // A fraction and an offset, so carriage is shown verbatim, not normalized.
    const expiresAt = `${new Date().getUTCFullYear() + 2}-01-01T00:00:00.5+02:00`;
    const grant = await mintGrant({ missionExpiresAt: expiresAt });
    const { access_token } = await server.redeem(grant, clientJkt);
    const local = claimsOf(access_token);
    expect(local.mission.expires_at).toBe(expiresAt);
    expect(local.mission).toEqual(claimsOf(grant).mission);
  });

  it("keeps the local token within the grant's exp when the Mission's expires_at lies far beyond it, returning no refresh_token", async () => {
    const server = await ras();
    const nowS = Math.floor(Date.now() / 1000);
    const grant = await mintGrant({ exp: nowS + 30, missionExpiresAt: new Date((nowS + 86_400) * 1000).toISOString() });
    const response = await server.redeem(grant, clientJkt);
    expect(claimsOf(response.access_token).exp).toBeLessThanOrEqual(nowS + 30);
    expect(Object.keys(response).sort()).toEqual(["access_token", "expires_in"]);
  });
});

describe("RAS expiry clamp rejected before jti consumption (@spec cross-domain#dual-axis)", () => {
  it("refuses a grant whose clamped expiry has already elapsed, without consuming its one-time jti", async () => {
    const fixedNowS = Math.floor(Date.now() / 1000);
    const fixedNow = new Date(fixedNowS * 1000);
    const staleness = 300;
    let entitlementCalls = 0;
    const server = await ras({
      now: () => fixedNow,
      entitlementStalenessBoundSeconds: staleness,
      entitlement: {
        resolve: async () => {
          entitlementCalls += 1;
          if (entitlementCalls === 1) {
            // Exactly at the staleness boundary: the entitlement observation
            // is still "current" (age == the declared bound), but it clamps
            // the entitlement freshness horizon down to fixedNowS itself --
            // an expiry that has already elapsed, not merely tight.
            return { entitled: true, observed_at: new Date((fixedNowS - staleness) * 1000).toISOString() };
          }
          // Second call: comfortably fresh, so the clamp no longer elapses.
          return { entitled: true, observed_at: fixedNow.toISOString() };
        },
      },
    });
    const grant = await mintGrant({ exp: fixedNowS + 600 });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
    // The one-time jti was NOT consumed by the rejected attempt: redeeming
    // the SAME grant again (now with a fresh entitlement observation)
    // succeeds rather than failing on replay.
    const { access_token } = await server.redeem(grant, clientJkt);
    expect(access_token).toBeTruthy();
  });
});

describe("RAS emits only the constraints keys the destination resource enforces (@spec resource-access#resource-access-type)", () => {
  const details = (token: string) => JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString()).authorization_details;
  const windowed: AuthorityEntry = {
    type: "mission_resource_access", resource: AUDIENCE, actions: ["journal-entries.write"],
    constraints: { time_window: { not_after: FAR_PAST } },
  };
  const vendorBound: AuthorityEntry = {
    type: "mission_resource_access", resource: AUDIENCE, actions: ["invoices.read"],
    constraints: { vendors: ["acme"] },
  };
  const otherCapped: AuthorityEntry = {
    type: "mission_resource_access", resource: "https://other.example.test/mcp", actions: ["reports.read"],
    constraints: { max_amount: { amount: "10.00", currency: "USD" } },
  };

  const otherOpen: AuthorityEntry = {
    type: "mission_resource_access", resource: "https://other.example.test/mcp", actions: ["reports.read"],
  };

  it("drops whole an entry carrying a key the resource does not list, and keeps listed keys intact", async () => {
    const server = await ras({ resourceConstraintsSupported: { [AUDIENCE]: ["vendors"] } });
    const result = await server.redeem(await mintGrant({ authorizationDetails: [windowed, vendorBound] }), clientJkt);
    expect(details(result.access_token)).toEqual([vendorBound]);
  });

  it("drops whole a constrained entry for a resource it has no enforcement knowledge of, and keeps an unconstrained one", async () => {
    const grantDetails = [vendorBound, otherCapped, otherOpen];
    // Knowledge for another resource only: that resource's listed key survives.
    const listedElsewhere = await ras({ resourceConstraintsSupported: { [AUDIENCE]: ["vendors", "max_amount"] } });
    const listed = await listedElsewhere.redeem(await mintGrant({ authorizationDetails: grantDetails }), clientJkt);
    expect(details(listed.access_token)).toEqual([vendorBound, otherOpen]);
    // No knowledge configured at all: no key survives, the unconstrained entry does.
    const { resourceConstraintsSupported: _declared, ...withoutKnowledge } = await rasConfig();
    const none = new ResourceAuthorizationServer(withoutKnowledge);
    const unlisted = await none.redeem(await mintGrant({ authorizationDetails: grantDetails }), clientJkt);
    expect(details(unlisted.access_token)).toEqual([otherOpen]);
  });

  it("an empty key list admits only a resource's unconstrained entries (boundary)", async () => {
    const server = await ras({ resourceConstraintsSupported: { [AUDIENCE]: [], "https://other.example.test/mcp": [] } });
    const result = await server.redeem(
      await mintGrant({ authorizationDetails: [vendorBound, otherCapped, otherOpen, DEFAULT_CEILING[0]] }),
      clientJkt,
    );
    expect(details(result.access_token)).toEqual([otherOpen, DEFAULT_CEILING[0]]);
  });

  describe("an entry is checked against every listed resource whose tree overlaps it (@spec resource-access#resource-matching, #1276)", () => {
    const ORIGIN = "https://saas.example.test/";
    const ADMIN = `${AUDIENCE}/admin`;
    const SIBLING = "https://saas.example.test/mcp-other";
    /** A destination ceiling over the whole origin, so only the key filter narrows. */
    const ORIGIN_CEILING: AuthorityEntry[] = [
      { type: "mission_resource_access", resource: ORIGIN, resource_match: "prefix", actions: ["invoices.read"] },
    ];
    const at = (resource: string, constraints: Record<string, unknown>, prefix = false): AuthorityEntry =>
      ({
        type: "mission_resource_access",
        resource,
        ...(prefix ? { resource_match: "prefix" } : {}),
        actions: ["invoices.read"],
        constraints,
      }) as AuthorityEntry;
    const VENDORS = { vendors: ["acme"] };
    const WINDOW = { time_window: { not_after: FAR_FUTURE } };
    const mint = async (supported: Record<string, string[]>, entries: AuthorityEntry[]) => {
      const server = await ras({ localCeiling: ORIGIN_CEILING, resourceConstraintsSupported: supported });
      return details((await server.redeem(await mintGrant({ authorizationDetails: entries }), clientJkt)).access_token);
    };

    it("checks a finer exact entry and a prefix entry within a listed resource against that resource's keys", async () => {
      const kept = [at(`${AUDIENCE}/invoices/inv-1`, VENDORS), at(`${AUDIENCE}/invoices`, VENDORS, true)];
      const dropped = [at(`${AUDIENCE}/invoices/inv-2`, WINDOW), at(`${AUDIENCE}/archive`, WINDOW, true)];
      expect(await mint({ [AUDIENCE]: ["vendors"] }, [...kept, ...dropped])).toEqual(kept);
    });

    it("checks a prefix entry whose base contains listed resources against each one's keys", async () => {
      const supported = { [AUDIENCE]: ["vendors"], [ADMIN]: ["vendors", "time_window"] };
      const vendors = at(ORIGIN, VENDORS, true);
      // Both listed resources lie within the base: the key must be listed for each.
      expect(await mint(supported, [vendors, at(ORIGIN, WINDOW, true)])).toEqual([vendors]);
    });

    it("checks an entry overlapping two listed resources against both lists", async () => {
      const supported = { [AUDIENCE]: ["vendors", "time_window"], [ADMIN]: ["vendors"] };
      const vendors = at(`${ADMIN}/users`, VENDORS);
      // Within both the audience's tree and the admin tree: admin lacks time_window.
      expect(await mint(supported, [vendors, at(`${ADMIN}/users`, WINDOW)])).toEqual([vendors]);
    });

    it("does not pair a listed resource with a sibling outside its segment boundary (boundary)", async () => {
      const open = at(SIBLING, {});
      const { constraints: _none, ...openEntry } = open;
      // The sibling overlaps no listed resource, so it is known to be enforced nowhere.
      expect(await mint({ [AUDIENCE]: ["vendors"] }, [at(SIBLING, VENDORS), openEntry as AuthorityEntry])).toEqual([
        openEntry,
      ]);
    });
  });

  it("refuses when no entry survives, without consuming the grant", async () => {
    const supported = ["vendors"];
    const server = await ras({ resourceConstraintsSupported: { [AUDIENCE]: supported } });
    const grant = await mintGrant({ authorizationDetails: [windowed] });
    await expect(server.redeem(grant, clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
    supported.push("time_window");
    const result = await server.redeem(grant, clientJkt);
    expect(details(result.access_token)).toEqual([windowed]);
  });

  it("malformed resourceConstraintsSupported configuration fails at startup", async () => {
    for (const resourceConstraintsSupported of [[], "vendors", { [AUDIENCE]: "vendors" }, { [AUDIENCE]: [""] }]) {
      await expect(ras({ resourceConstraintsSupported } as unknown as Partial<RasConfig>)).rejects.toThrow(
        "resourceConstraintsSupported",
      );
    }
  });
});

describe("a trust anchor that resolves keys per grant (@spec #831 C2)", () => {
  it("redeems a grant whose key the resolver returns, and refuses one it refuses or answers with another key", async () => {
    const resolving = (resolveKey: NonNullable<Extract<RasConfig["trustedIssuers"][string], { resolveKey: unknown }>>["resolveKey"]) =>
      ras({ trustedIssuers: { [AS_ISS]: { resolveKey } } });
    const byKid = await resolving(async (header) => {
      if (header.kid !== "as-token") throw new Error(`no key ${String(header.kid)}`);
      return asKeys.publicKey;
    });
    expect((await byKid.redeem(await mintGrant(), clientJkt)).access_token).toBeTypeOf("string");
    const refusing = await resolving(async () => {
      throw new Error("unavailable");
    });
    await expect(refusing.redeem(await mintGrant(), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
    const other = await generateKeyPair("ES256", { extractable: true });
    const wrong = await resolving(async () => other.publicKey);
    await expect(wrong.redeem(await mintGrant(), clientJkt)).rejects.toMatchObject({ code: "invalid_grant" });
  });
});
