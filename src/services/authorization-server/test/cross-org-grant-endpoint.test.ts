/**
 * @spec cross-org-delegation#projection-exchange — the RFC 8693 token-exchange
 * seam on the real `/token` endpoint: a destination Resource AS accepts a
 * Chain Presentation and mints an audience-local Mission-bound access token.
 * `verifyCrossOrgChain`'s own conformance matrix (widening, substitution,
 * missing hops, untrusted issuers, ...) is exercised in
 * cross-org-delegation.test.ts against the kernel functions directly; this
 * file exercises the ADAPTER around it over a real HTTP AS built with
 * `crossOrg` configured: the wire shape, leaf proof of possession, the
 * origin-principal mapping, the local-ceiling intersection, the mint, error
 * minimization on refusals, and derivation evidence. The chain is the AAT
 * -02 wire with `mission_constraints`, and the local token carries both
 * layers' restrictions or the exchange is refused (#1759).
 */

import { type Server } from "node:http";
import {
  calculateJwkThumbprint,
  createRemoteJWKSet,
  decodeJwt,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
  type JWK,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  type AttenuationOperations,
  chainDigest,
  ResourceContractDeclarations,
  type ResourceContractRef,
  resourceContractDigest,
} from "@mission/core";
import { TEST_OPERATIONS } from "./attenuation.helper.js";
import { SWITCHED_RETRY_AFTER_S, switchableDpopReplay } from "./dpop-replay-switch.helper.js";
import {
  buildAuthorizationServer,
  deriveCrossOrgRoot,
  mintCrossOrgChild,
  MissionKernel,
  validateMissionIntent,
  type AuthorityEntry,
  type BuiltAs,
  type CrossOrgDerivationRecord,
  type CrossOrgOptions,
  type FederationConfig,
} from "../src/index.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { liveCapabilities, UNDECLARED_VARIANTS, withCapability } from "./transformation-capabilities.helper.js";
import { SCOPE_PROJECTION } from "@mission/demo-data";
import { FAR_EXPIRES_AT, FIXTURE_EXPIRES_AT, daysAfter } from "./relative-expiry.helper.js";

const PORT = 14503;
const ISSUER = `http://localhost:${PORT}`;
const ORIGIN_ISS = "https://as.org1.test";
/** The destination's protected resource; also the requested audience. */
const RESOURCE = "https://api.org3.test";
const ORIGIN_SUBJECT = { iss: "https://id.org1.test", sub: "p-alice" };
const LOCAL_SUB = "local-bob";
const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
const CHAIN_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:mission-delegation-chain";
const READ = "payments:invoice.read";
const SCHEDULE = "payments:payment.schedule";

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };

let as: BuiltAs;
let asServer: Server;
let clientKey: CryptoKey;
let remoteJwks: ReturnType<typeof createRemoteJWKSet>;
let originKernel: MissionKernel;
let originKeys: Keys; // origin Mission Issuer signing key ("as-token")
/** Mutated between tests; the same object identity is captured by the AS at boot. */
let crossOrgOptions: CrossOrgOptions;
let evidence: CrossOrgDerivationRecord[];

const FULL_CEILING: AuthorityEntry[] = [
  { type: "mission_resource_access", resource: RESOURCE, actions: [READ, SCHEDULE], constraints: { max_amount: { amount: "500.00", currency: "USD" } } },
];
/**
 * @spec mission#scope-projection — this destination classifies its local
 * resource as an `authorization_details` consumer (so the exchange mints no
 * `scope`); the scope-projection describe below swaps the entry.
 */
/** The live transformation capabilities the AS reads at every projection (#1377, D1037). */
const CAPS = liveCapabilities();
const SCOPE_MAPPING = {
  audiences: {
    ...SCOPE_PROJECTION.audiences,
    // Mission-aware: this destination processes the act chain the exchange
    // mints, and enforces the max_amount its ceiling carries (#1266).
    [RESOURCE]: {
      version: "xorg-1",
      mission_aware: true,
      mode: "authorization_details",
      mission_constraints_supported: ["max_amount"],
    },
  } as Record<string, unknown>,
};
const READ_ONLY_CEILING: AuthorityEntry[] = [
  { type: "mission_resource_access", resource: RESOURCE, actions: [READ], constraints: { max_amount: { amount: "500.00", currency: "USD" } } },
];
const DISJOINT_CEILING: AuthorityEntry[] = [
  { type: "mission_resource_access", resource: "https://unrelated.test", actions: ["storage:object.read"] },
];

/**
 * @spec resource-access#resource-contract: the resource's contracts as each
 * side declares them; an entry carries one only when its proposal does.
 * CONTRACT is declared alike on both sides, v1 superseded within retention
 * and v2 current. The others are current at the origin, so a Mission can
 * carry them, and stand otherwise at the destination (D941): RETIRED
 * retired, PAST superseded past its retention, WITHIN superseded within it,
 * and UNDECLARED not declared there at all.
 */
const CONTRACT_BASE = "https://api.org3.test/contracts";
const CONTRACT = `${CONTRACT_BASE}/payments`;
const RETIRED = `${CONTRACT_BASE}/retired`;
const PAST = `${CONTRACT_BASE}/past-retention`;
const WITHIN = `${CONTRACT_BASE}/within-retention`;
const UNDECLARED = `${CONTRACT_BASE}/undeclared`;
const contractDoc = (version: string, id = CONTRACT) => ({
  id,
  version,
  operation_profile: `profile-${version}`,
  operations: { op_0: { action: READ }, op_1: { action: SCHEDULE } },
});
const contractRef = (version: string, id = CONTRACT): ResourceContractRef => ({
  id,
  version,
  digest: resourceContractDigest(contractDoc(version, id)),
});
const V1 = contractRef("v1");
const V2 = contractRef("v2");
const declaredVersion = (id: string, version: string, state: string, retainedUntil?: string) => ({
  version,
  state,
  ...(retainedUntil ? { retained_until: retainedUntil } : {}),
  digest: contractRef(version, id).digest,
  document: contractDoc(version, id),
});
const declaration = (id: string, versions: unknown[]) => ({
  resource: RESOURCE,
  resource_match: "prefix",
  id,
  requires_reference: [],
  versions,
});
const PAYMENTS_DECLARATION = declaration(CONTRACT, [
  declaredVersion(CONTRACT, "v1", "superseded", FAR_EXPIRES_AT),
  declaredVersion(CONTRACT, "v2", "current"),
]);
const ORIGIN_CONTRACTS = new ResourceContractDeclarations([
  PAYMENTS_DECLARATION,
  ...[RETIRED, PAST, WITHIN, UNDECLARED].map((id) => declaration(id, [declaredVersion(id, "v1", "current")])),
]);
const DESTINATION_CONTRACTS = new ResourceContractDeclarations([
  PAYMENTS_DECLARATION,
  declaration(RETIRED, [declaredVersion(RETIRED, "v1", "retired"), declaredVersion(RETIRED, "v2", "current")]),
  declaration(PAST, [declaredVersion(PAST, "v1", "superseded", "2020-01-01T00:00:00Z"), declaredVersion(PAST, "v2", "current")]),
  declaration(WITHIN, [declaredVersion(WITHIN, "v1", "superseded", FAR_EXPIRES_AT), declaredVersion(WITHIN, "v2", "current")]),
]);

async function pub(k: Keys): Promise<JWK> {
  return exportJWK(k.publicKey) as Promise<JWK>;
}

async function newKeys(): Promise<Keys> {
  return generateKeyPair("ES256", { extractable: true });
}

/**
 * Approve an origin Mission (subject defaults to ORIGIN_SUBJECT) and derive +
 * mint a root -> leaf (key-only) chain. Root and leaf-hop actor identity are
 * out of scope here (cross-org-delegation.test.ts already covers named-hop
 * attestation); this file only needs a chain that verifies.
 */
async function buildChain(
  opts: {
    actions?: string[];
    maxAmount?: string;
    subject?: { iss: string; sub: string };
    resourceContract?: ResourceContractRef;
    rootAud?: string[];
    /** The leaf's authority, from the root's; defaults to the root's unchanged. */
    leaf?: (root: Awaited<ReturnType<typeof deriveCrossOrgRoot>>) => Parameters<typeof mintCrossOrgChild>[2];
  } = {},
): Promise<{ chain: string[]; leafKeys: Keys; tools: Record<string, Record<string, unknown>>; missionId: string }> {
  const actions = opts.actions ?? [READ, SCHEDULE];
  const rootKeys = await newKeys();
  const leafKeys = await newKeys();
  const mission = originKernel.approve({
    intent: validateMissionIntent(
      JSON.stringify({ goal: "Cross-org reconcile", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT }),
    ),
    proposedAuthority: [
      {
        type: "mission_resource_access",
        resource: RESOURCE,
        actions,
        constraints: { max_amount: { amount: opts.maxAmount ?? "500.00", currency: "USD" } },
        delegation: { max_depth: 3 },
        ...(opts.resourceContract ? { resource_contract: opts.resourceContract } : {}),
      },
    ] as never,
    subject: opts.subject ?? ORIGIN_SUBJECT,
    approver: { iss: "https://id.org1.test", sub: "bob" },
    clientId: "agent-a",
    approvalEventId: `apev-${crypto.randomUUID()}`,
  });
  const derived = await deriveCrossOrgRoot(originKernel, originKeys.privateKey, "as-token", {
    missionId: mission.id,
    aud: opts.rootAud ?? RESOURCE,
    clientId: "agent-a",
    cnfJwk: await pub(rootKeys),
    operations: TEST_OPERATIONS,
    actor: { iss: "https://id.org1.test", sub: "wl-agent-a" },
    mappingVersion: "map-1",
  });
  const leaf = await mintCrossOrgChild(derived.root, rootKeys.privateKey, opts.leaf ? opts.leaf(derived) : derived, {
    cnfJwk: await pub(leafKeys),
    aud: RESOURCE,
  });
  return { chain: [derived.root, leaf], leafKeys, tools: derived.tools, missionId: mission.id };
}

function present(chain: string[]): string {
  return Buffer.from(JSON.stringify({ aat_chain: chain }), "utf8").toString("base64url");
}

/** The authority details of a minted local access token. */
function localDetails(accessToken: string): Array<Record<string, unknown>> {
  const payload = JSON.parse(Buffer.from(accessToken.split(".")[1] as string, "base64url").toString()) as {
    authorization_details: Array<Record<string, unknown>>;
  };
  return payload.authorization_details;
}

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);
}

async function dpopProof(keys: Keys, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

/** A DPoP proof with exactly the given claims beside htu, htm and jti: no `iat` unless `claims` sets one. */
async function rawProof(keys: Keys, claims: Record<string, unknown>): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .sign(keys.privateKey);
}

interface ExchangeOpts {
  subjectToken: string;
  audience?: string;
  dpop?: string; // a raw override; when absent, a fresh proof is signed with `leafKeys`
  leafKeys?: Keys;
  /** Extra request parameters. */
  extra?: Record<string, string>;
}

async function exchange(opts: ExchangeOpts): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const dpop = opts.dpop ?? (opts.leafKeys ? await dpopProof(opts.leafKeys) : undefined);
  return fetch(htu, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(dpop !== undefined ? { dpop } : {}),
    },
    body: new URLSearchParams({
      grant_type: GRANT_TYPE,
      subject_token: opts.subjectToken,
      subject_token_type: CHAIN_TOKEN_TYPE,
      audience: opts.audience ?? RESOURCE,
      ...opts.extra,
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
}

/** The token endpoint's DPoP replay cache, switchable to full (#1173). */
const replay = switchableDpopReplay();

beforeAll(async () => {
  originKeys = await newKeys();
  const originPubJwk = { ...(await exportJWK(originKeys.publicKey)), kid: "as-token", alg: "ES256" };
  const federation: FederationConfig = {
    issuers: [{ issuer: ORIGIN_ISS, jwks: { keys: [originPubJwk as JWK] } }],
    attestationSources: [],
    actorCredentialTypes: [],
    bounds: { maxHops: 6, maxBytes: 200_000 },
    stateFreshnessSeconds: 300,
  };
  const originPolicy = {
    policy_version: "xorg-endpoint-1",
    ceiling: [
      {
        type: "mission_resource_access",
        resource: RESOURCE,
        actions: [READ, SCHEDULE],
        constraints: { max_amount: { amount: "500.00", currency: "USD" } },
        delegation: { max_depth: 3 },
      },
    ],
  };
  originKernel = new MissionKernel({
    issuer: ORIGIN_ISS,
    policy: originPolicy as never,
    // The origin org's principals are issued by its own identity provider,
    // distinct from the AS that issues its Missions (#829).
    principalIssuer: "https://id.org1.test",
    authoritySourceCatalog: testAuthoritySourceCatalog(originPolicy.ceiling, ["agent-a"], ["bob"]),
    statusKey: originKeys.privateKey,
    statusKid: "as-status",
    resourceContracts: ORIGIN_CONTRACTS,
  });
  evidence = [];
  crossOrgOptions = {
    federation,
    authorizeRelease: (issuer, id) => originKernel.gateActive(id).issuer === issuer,
    stateSource: () => ({ state: "active", observedAtS: Math.floor(Date.now() / 1000) }),
    mappingPolicy: {
      id: "xorg-map",
      version: "v1",
      entries: [
        {
          origin: ORIGIN_SUBJECT,
          local_sub: LOCAL_SUB,
          observed_at: "2020-01-01T00:00:00Z",
          valid_until: FAR_EXPIRES_AT,
        },
      ],
    },
    localCeiling: FULL_CEILING,
    operations: TEST_OPERATIONS,
    evidence,
    accessTokenTTL: 300,
    // Always entitled, freshly observed: this file exercises the mapping
    // and ceiling axes; cross-org-entitlement.test.ts exercises this one.
    entitlement: { resolve: async () => ({ entitled: true, observed_at: new Date().toISOString() }) },
    entitlementStalenessBoundSeconds: 86_400,
  };

  as = await buildAuthorizationServer({
    // @spec #1173 (D375): switchable to full for the cache-bound cases.
    dpopProofReplay: replay,
    issuer: ISSUER,
    crossOrg: crossOrgOptions,
    scopeProjection: SCOPE_MAPPING as never,
    transformationCapabilities: CAPS,
    // @spec cross-org-delegation#projection (D941): the destination's own
    // declarations, which a projected resource_contract must resolve under.
    resourceContracts: DESTINATION_CONTRACTS,
  });
  asServer = as.provider.listen(PORT);
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  remoteJwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
});

afterAll(() => {
  asServer?.close();
});

describe("leaf proof of possession (@spec cross-org-delegation#projection-exchange)", () => {
  it("refuses a missing DPoP proof invalid_dpop_proof, minting nothing and recording no derivation; the same exchange under the leaf's proof then succeeds (D1419 (5), D1478)", async () => {
    // A fixed instant for the whole exchange pair (D1091).
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const { chain, leafKeys } = await buildChain();
      const recorded = evidence.length;
      const res = await exchange({ subjectToken: present(chain) });
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_dpop_proof");
      expect(Object.keys(body).sort()).toEqual(["error", "error_description"]);
      expect(evidence.length).toBe(recorded);
      const ok = await exchange({ subjectToken: present(chain), leafKeys });
      const okBody = (await ok.json()) as { access_token?: string };
      expect(ok.status, JSON.stringify(okBody)).toBe(200);
      expect(typeof okBody.access_token).toBe("string");
      expect(evidence.length).toBe(recorded + 1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("refuses a structurally invalid DPoP proof (invalid_dpop_proof)", async () => {
    const { chain, leafKeys } = await buildChain();
    // A proof that verifies under the leaf key but is bound to the WRONG htm,
    // so the manual htu/htm check inside the try block throws.
    const badProof = await dpopProof(leafKeys, { htm: "GET" });
    const res = await exchange({ subjectToken: present(chain), dpop: badProof });
    const body = (await res.json()) as { error: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
  });

  // @spec RFC 9449 Section 11.1 (#1173, D375): at the replay cache's bound.
  it("at the replay cache's bound refuses a new leaf proof temporarily_unavailable with Retry-After, and keeps a seen proof a replay", async () => {
    const first = await buildChain();
    const accepted = await dpopProof(first.leafKeys);
    expect((await exchange({ subjectToken: present(first.chain), dpop: accepted })).status).toBe(200);
    const second = await buildChain();
    replay.full = true;
    try {
      const label = "a new proof";
      const res = await exchange({ subjectToken: present(second.chain), leafKeys: second.leafKeys });
      const body = (await res.json()) as { error?: string; access_token?: string };
      expect(res.status, `${label}: ${JSON.stringify(body)}`).toBe(503);
      expect(body.error, label).toBe("temporarily_unavailable");
      expect(res.headers.get("retry-after"), label).toBe(String(SWITCHED_RETRY_AFTER_S));
      expect(body.access_token, label).toBeUndefined();
      const replayed = await exchange({ subjectToken: present(first.chain), dpop: accepted });
      const replayedBody = (await replayed.json()) as { error?: string; error_description?: string };
      expect(replayed.status, "a seen proof").toBe(400);
      expect(replayedBody.error, "a seen proof").toBe("invalid_dpop_proof");
      expect(replayedBody.error_description, "a seen proof").toContain("replayed");
    } finally {
      replay.full = false;
    }
    expect((await exchange({ subjectToken: present(second.chain), leafKeys: second.leafKeys })).status).toBe(200);
  });

  // @spec RFC 9449 Section 4.3 (#1173): the leaf key's proof is complete and fresh.
  it("refuses a proof with no iat, a non-numeric iat, or an iat outside the acceptance window; one inside the window is accepted once and its replay refused", async () => {
    const nowS = (): number => Math.floor(Date.now() / 1000);
    const outside = [
      { label: "no iat", claims: {}, description: "DPoP proof has no iat" },
      { label: "a non-numeric iat", claims: { iat: "now" }, description: "invalid DPoP proof" },
      { label: "a boolean iat", claims: { iat: true }, description: "invalid DPoP proof" },
      { label: "a day old", claims: { iat: nowS() - 86_400 }, description: "outside the acceptance window" },
      { label: "past the window", claims: { iat: nowS() - 260 }, description: "outside the acceptance window" },
      { label: "an hour ahead", claims: { iat: nowS() + 3_600 }, description: "outside the acceptance window" },
    ];
    const { chain, leafKeys } = await buildChain();
    for (const { label, claims, description } of outside) {
      const res = await exchange({ subjectToken: present(chain), dpop: await rawProof(leafKeys, claims) });
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_dpop_proof");
      expect(body.error_description, label).toContain(description);
      expect(body.access_token, label).toBeUndefined();
    }
    for (const offset of [-230, 50]) {
      const fresh = await buildChain();
      const proof = await rawProof(fresh.leafKeys, { iat: nowS() + offset });
      const ok = await exchange({ subjectToken: present(fresh.chain), dpop: proof });
      expect(ok.status, `iat ${offset}: ${JSON.stringify(await ok.clone().json())}`).toBe(200);
      const replay = await exchange({ subjectToken: present(fresh.chain), dpop: proof });
      const replayBody = (await replay.json()) as { error?: string; error_description?: string };
      expect(replay.status, `iat ${offset}, replayed`).toBe(400);
      expect(replayBody.error, `iat ${offset}, replayed`).toBe("invalid_dpop_proof");
      expect(replayBody.error_description, `iat ${offset}, replayed`).toContain("replayed");
    }
  });

  // @spec cross-org-delegation#projection-exchange (#1759): a DPoP proof
  // passes RFC 9449 Section 4.3, including its method and URI binding.
  it("refuses a DPoP proof bound to another URI or another method (invalid_dpop_proof)", async () => {
    for (const [label, claims] of [
      ["another htu", { htu: "https://elsewhere.test/token" }],
      ["another htm", { htm: "GET" }],
    ] as const) {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), dpop: await dpopProof(leafKeys, claims) });
      const body = (await res.json()) as { error?: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_dpop_proof");
    }
  });

  it("refuses a DPoP proof over a key that is not the leaf's cnf key (invalid_grant)", async () => {
    const { chain } = await buildChain();
    const otherKeys = await newKeys(); // valid proof, but not the leaf's key
    const res = await exchange({ subjectToken: present(chain), leafKeys: otherKeys });
    const body = (await res.json()) as { error: string; error_description: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(body.error_description).toBe("chain verification failed");
  });
});

describe("audience validation (@spec cross-org-delegation#projection-exchange)", () => {
  /**
   * Run `fn` with `audience` known to this destination's scope mapping as
   * RESOURCE is, so only the chain's audience can refuse it.
   */
  async function withKnownAudience(audience: string, fn: () => Promise<void>): Promise<void> {
    SCOPE_MAPPING.audiences[audience] = SCOPE_MAPPING.audiences[RESOURCE];
    try {
      await fn();
    } finally {
      delete SCOPE_MAPPING.audiences[audience];
    }
  }

  it("refuses an audience outside the leaf's aud (invalid_target)", async () => {
    const OUTSIDE = "https://not-the-resource.test";
    await withKnownAudience(OUTSIDE, async () => {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys, audience: OUTSIDE });
      const body = (await res.json()) as { error: string };
      expect(res.status).toBe(400);
      expect(body.error).toBe("invalid_target");
    });
  });

  // @spec cross-org-delegation#projection-exchange (#1759): the requested
  // audience is within the aud of every hop, not of the root alone.
  it("refuses an audience the root's aud names but a later hop's does not (invalid_target)", async () => {
    const OTHER = "https://api2.org3.test";
    await withKnownAudience(OTHER, async () => {
      const { chain, leafKeys } = await buildChain({ rootAud: [RESOURCE, OTHER] });
      const res = await exchange({ subjectToken: present(chain), leafKeys, audience: OTHER });
      const body = (await res.json()) as { error: string };
      expect(res.status).toBe(400);
      expect(body.error).toBe("invalid_target");
      // The same chain projects for the audience every hop names.
      const ok = await exchange({ subjectToken: present(chain), leafKeys });
      expect(ok.status).toBe(200);
    });
  });
});

describe("both layers' restrictions in the local token (@spec cross-org-delegation#projection, #1759)", () => {
  it("refuses projection after revocation during signing despite an active observation", async () => {
    const { chain, leafKeys, missionId } = await buildChain();
    const authorize = crossOrgOptions.authorizeRelease;
    const before = evidence.length;
    try {
      crossOrgOptions.authorizeRelease = (issuer, id) => {
        originKernel.transition(missionId, "revoke");
        return authorize(issuer, id);
      };
      const response = await exchange({ subjectToken: present(chain), leafKeys });
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({ error: "invalid_grant" });
      expect(evidence).toHaveLength(before);
    } finally {
      crossOrgOptions.authorizeRelease = authorize;
    }
  });

  it("carries the Mission entry's resource_contract and constraints into the local token", async () => {
    const { chain, leafKeys } = await buildChain({ resourceContract: V2 });
    const before = evidence.length;
    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as { access_token: string };
    expect(res.status).toBe(200);
    const details = localDetails(body.access_token);
    expect(details.length).toBeGreaterThan(0);
    for (const d of details) {
      expect(d.resource_contract).toEqual(V2);
      expect(d.constraints).toEqual({ max_amount: { amount: "500.00", currency: "USD" } });
    }
    const record = evidence[before] as CrossOrgDerivationRecord;
    expect(record.input_authority.every((e) => (e as { resource_contract?: unknown }).resource_contract !== undefined)).toBe(true);
  });

  it("refuses a hop whose resource_contract differs from its parent's (invalid_grant)", async () => {
    const { chain, leafKeys } = await buildChain({
      resourceContract: V2,
      leaf: (root) => ({
        tools: root.tools,
        missionConstraints: Object.fromEntries(
          Object.entries(root.missionConstraints).map(([t, v]) => [t, { ...v, resource_contract: V1 as unknown as Record<string, unknown> }]),
        ),
      }),
    });
    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as { error: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });

  it("refuses a leaf argument restriction the local token cannot represent (invalid_target), recording no evidence", async () => {
    const { chain, leafKeys } = await buildChain({
      leaf: (root) => ({
        tools: Object.fromEntries(
          Object.keys(root.tools).map((t) => [t, { target_id: { constraint_type: "exact", value: "inv-1" } }]),
        ),
        missionConstraints: root.missionConstraints,
      }),
    });
    const before = evidence.length;
    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as { error: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_target");
    expect(evidence.length).toBe(before);
  });

  it("refuses a leaf resource_contract the destination does not declare, has retired, or holds superseded past retention (invalid_target), recording no evidence", async () => {
    for (const [label, id] of [
      ["undeclared", UNDECLARED],
      ["retired", RETIRED],
      ["superseded past retention", PAST],
    ] as const) {
      const { chain, leafKeys } = await buildChain({ resourceContract: contractRef("v1", id) });
      const before = evidence.length;
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { error: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_target");
      expect(evidence.length, label).toBe(before);
    }
  });

  it("projects a leaf resource_contract the destination holds superseded within retention", async () => {
    const ref = contractRef("v1", WITHIN);
    const { chain, leafKeys } = await buildChain({ resourceContract: ref });
    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as { access_token: string };
    expect(res.status).toBe(200);
    for (const d of localDetails(body.access_token)) expect(d.resource_contract).toEqual(ref);
  });

  it("refuses a leaf constraint the destination's consumer does not establish (invalid_target)", async () => {
    const noAmount: AttenuationOperations = (resource, action) =>
      TEST_OPERATIONS(resource, action)?.map((op) => ({ ...op, establishes: op.establishes.filter((k) => k !== "max_amount") }));
    crossOrgOptions.operations = noAmount;
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { error: string };
      expect(res.status).toBe(400);
      expect(body.error).toBe("invalid_target");
    } finally {
      crossOrgOptions.operations = TEST_OPERATIONS;
    }
  });
});

describe("origin-principal mapping and local-ceiling intersection (@spec cross-org-delegation#projection-exchange)", () => {
  it("refuses a chain whose origin subject has no registered mapping (invalid_grant)", async () => {
    const { chain, leafKeys } = await buildChain({ subject: { iss: "https://id.org1.test", sub: "unmapped-carol" } });
    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as { error: string; error_description: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(body.error_description).toBe("chain verification failed");
  });

  it("refuses a chain whose authority does not intersect the local ceiling (invalid_grant)", async () => {
    crossOrgOptions.localCeiling = DISJOINT_CEILING;
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { error: string; error_description: string };
      expect(res.status).toBe(400);
      expect(body.error).toBe("invalid_grant");
      expect(body.error_description).toBe("chain verification failed");
    } finally {
      crossOrgOptions.localCeiling = FULL_CEILING;
    }
  });

  it("narrows the projected authority to the local ceiling, never exceeding it", async () => {
    crossOrgOptions.localCeiling = READ_ONLY_CEILING;
    try {
      const before = evidence.length;
      const { chain, leafKeys } = await buildChain(); // origin grants READ + SCHEDULE
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { authorization_details: AuthorityEntry[] };
      expect(res.status).toBe(200);
      expect(body.authorization_details).toHaveLength(1);
      expect(body.authorization_details[0]?.actions).toEqual([READ]);
      // The projected set never exceeds the ceiling: every action is a ceiling action.
      const ceilingActions = new Set(READ_ONLY_CEILING.flatMap((e) => e.actions));
      for (const entry of body.authorization_details) {
        for (const action of entry.actions) expect(ceilingActions.has(action)).toBe(true);
      }
      // The origin granted both actions; the ceiling narrowed the projection down to one.
      const record = evidence[evidence.length - 1] as CrossOrgDerivationRecord;
      expect(evidence.length).toBe(before + 1);
      expect(record.input_authority.flatMap((e) => e.actions)).toEqual(expect.arrayContaining([READ, SCHEDULE]));
      expect(record.output_authority).toEqual(body.authorization_details);
      expect(record.output_authority).not.toEqual(record.input_authority);
    } finally {
      crossOrgOptions.localCeiling = FULL_CEILING;
    }
  });
});

describe("the minted token and derivation evidence (@spec cross-org-delegation#projection-exchange, #projection)", () => {
  // @spec mission-base#exchange (#2095, D1378): `audience` selects among the
  // access-token exchanges only, so the Chain Presentation exchange, which
  // takes audience itself, keeps its own route.
  it("serves a Chain Presentation carrying audience, resource and the access-token requested_token_type", async () => {
    const { chain, leafKeys } = await buildChain();
    const res = await exchange({
      subjectToken: present(chain),
      leafKeys,
      extra: { resource: RESOURCE, requested_token_type: "urn:ietf:params:oauth:token-type:access_token" },
    });
    const body = (await res.json()) as { access_token?: string; issued_token_type?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.issued_token_type).toBe("urn:ietf:params:oauth:token-type:access_token");
  });

  it("mints a local access token with the expected claims and records derivation evidence", async () => {
    const before = evidence.length;
    const { chain, leafKeys, missionId } = await buildChain();
    const dpopJkt = await calculateJwkThumbprint(await pub(leafKeys));
    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as {
      access_token: string;
      issued_token_type: string;
      token_type: string;
      expires_in: number;
      authorization_details: AuthorityEntry[];
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.issued_token_type).toBe("urn:ietf:params:oauth:token-type:access_token");
    expect(body.token_type).toBe("DPoP");

    const { payload, protectedHeader } = await jwtVerify(body.access_token, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(protectedHeader.typ).toBe("at+jwt");
    expect(payload.sub).toBe(LOCAL_SUB);
    expect(payload.act).toEqual({ iss: ISSUER, sub: "ap-agent" }); // restarted act, local actor
    expect((payload.cnf as { jkt: string }).jkt).toBe(dpopJkt);
    expect(payload.mission).toMatchObject({
      id: missionId,
      issuer: ORIGIN_ISS,
      subject: ORIGIN_SUBJECT,
    });
    expect(payload.authorization_details).toEqual(body.authorization_details);

    // exp never outlives the leaf's own exp nor the configured local TTL.
    const leafPayload = JSON.parse(Buffer.from(chain[1]!.split(".")[1] as string, "base64url").toString()) as { exp: number; jti: string };
    const iat = payload.iat as number;
    expect(payload.exp).toBe(Math.min(iat + crossOrgOptions.accessTokenTTL, leafPayload.exp));

    expect(evidence.length).toBe(before + 1);
    const record = evidence[evidence.length - 1] as CrossOrgDerivationRecord;
    // @spec cross-org-delegation#projection: the chain digest over the
    // presented aat_chain, and the leaf's jti.
    expect(record.chain_digest).toBe(chainDigest(chain));
    expect(record.leaf_jti).toBe(leafPayload.jti);
    expect(record.output_authority).toEqual(body.authorization_details);
    // FULL_CEILING covers everything the origin granted, so this call narrows
    // nothing (the narrowing case is covered separately, below).
    expect(record.input_authority).toEqual(record.output_authority);
    expect(record.lineage).toHaveLength(2);
    expect(record.lineage[0]?.named).toBe(true); // the root actor
    expect(record.lineage[1]?.named).toBe(false); // the key-only leaf
    expect(record.policy).toEqual({ id: "xorg-map", version: "v1" });
    expect(record.principal_mapping.local).toBe(LOCAL_SUB);
    expect(new Date(record.principal_mapping.observed_at).getTime()).not.toBeNaN();
    expect(new Date(record.principal_mapping.valid_until).getTime()).toBeGreaterThan(
      new Date(record.principal_mapping.observed_at).getTime(),
    );
  });

  it("the local access token's Mission claim is exactly id, issuer and subject, with no authority_hash, while every hop of the presented chain carries it (@spec cross-org-delegation#projection-exchange, commitments#disclosure, #2095)", async () => {
    const { chain, leafKeys, missionId } = await buildChain();
    // The chain carries the Mission's authority_hash on every hop.
    const hops = chain.map((t) => decodeJwt(t).mission as Record<string, unknown>);
    const anchor = hops[0]?.authority_hash;
    expect(typeof anchor).toBe("string");
    expect(anchor).not.toBe("");
    for (const hop of hops) expect(hop.authority_hash).toBe(anchor);

    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as { access_token: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const { payload } = await jwtVerify(body.access_token, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(payload.mission).toEqual({ id: missionId, issuer: ORIGIN_ISS, subject: ORIGIN_SUBJECT });
  });

  it("the projection exchange's response carries no refresh_token (@spec mission-base#exchange, Stage 3 W1a C4)", async () => {
    const { chain, leafKeys } = await buildChain();
    const res = await exchange({ subjectToken: present(chain), leafKeys });
    const body = (await res.json()) as Record<string, unknown>;
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.issued_token_type).toBe("urn:ietf:params:oauth:token-type:access_token");
    expect(body).not.toHaveProperty("refresh_token");
  });
});

describe("scope projection on the cross-org exchange (@spec mission#scope-projection)", () => {
  const withAudience = async (entry: unknown, run: () => Promise<void>) => {
    const saved = SCOPE_MAPPING.audiences[RESOURCE];
    if (entry === undefined) delete SCOPE_MAPPING.audiences[RESOURCE];
    else SCOPE_MAPPING.audiences[RESOURCE] = entry;
    try {
      await run();
    } finally {
      SCOPE_MAPPING.audiences[RESOURCE] = saved;
    }
  };

  it("refuses invalid_target when the mapping does not know the requested audience", async () => {
    await withAudience(undefined, async () => {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { error?: string; error_description?: string };
      expect(res.status).toBe(400);
      expect(body.error).toBe("invalid_target");
      expect(body.error_description).toMatch(/no scope-projection mapping/);
    });
  });

  const scopeOnly = (missionAware: boolean) => {
    const rights = { type: "mission_resource_access", resource: RESOURCE, match: "exact" };
    return {
      version: "xorg-2",
      mission_aware: missionAware,
      mode: "scope_only",
      scopes: {
        "invoices.read": {
          rights: { ...rights, actions: [READ] },
          mandatory_controls: { max_amount: { amount: "500.00", currency: "USD" } },
        },
        // Aggregates an action the entry does not carry: never emitted.
        "invoices.admin": { rights: { ...rights, actions: [READ, "payments:invoice.delete"] }, mandatory_controls: {} },
      },
    };
  };

  it("emits only a proven-safe scope for a scope-only audience whose mandatory control covers the entry's max_amount", async () => {
    await withAudience(scopeOnly(true), async () => {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { access_token: string; scope?: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.scope).toBe("invoices.read");
      const { payload } = await jwtVerify(body.access_token, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
      expect(payload.scope).toBe("invoices.read");
      expect(payload.act).toBeDefined();
    });
  });

  // @spec mission#transformation-capabilities (#1377, D1037): "The AS MUST NOT
  // ... project to `scope` an entry of a type for which it has not declared
  // the corresponding capability."
  it("refuses invalid_target, recording no derivation evidence, while projection is omitted or false, where the declared server emits the safe scope", async () => {
    await withAudience(scopeOnly(true), async () => {
      for (const variant of UNDECLARED_VARIANTS) {
        await withCapability(CAPS, "projection", variant, async () => {
          const before = evidence.length;
          const { chain, leafKeys } = await buildChain();
          const res = await exchange({ subjectToken: present(chain), leafKeys });
          const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
          expect(res.status, `${variant}: ${JSON.stringify(body)}`).toBe(400);
          expect(body.error).toBe("invalid_target");
          expect(body.error_description).toMatch(/no safe scope projection/);
          expect(body.access_token).toBeUndefined();
          expect(evidence.length).toBe(before);
        });
      }
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { scope?: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.scope).toBe("invoices.read");
    });
  });
});

describe("delegated routing on the cross-org exchange (@spec mission#rs-enforcement)", () => {
  const withAudience = async (entry: unknown, run: () => Promise<void>) => {
    const saved = SCOPE_MAPPING.audiences[RESOURCE];
    SCOPE_MAPPING.audiences[RESOURCE] = entry;
    try {
      await run();
    } finally {
      SCOPE_MAPPING.audiences[RESOURCE] = saved;
    }
  };

  it("refuses invalid_target, recording no derivation evidence, when the act-bearing token's audience is not classified Mission-aware, even with a safe scope projection", async () => {
    const rights = { type: "mission_resource_access", resource: RESOURCE, match: "exact" };
    for (const entry of [
      {
        version: "xorg-3",
        mission_aware: false,
        mode: "scope_only",
        scopes: {
          "invoices.read": {
            rights: { ...rights, actions: [READ] },
            mandatory_controls: { max_amount: { amount: "500.00", currency: "USD" } },
          },
        },
      },
      { version: "xorg-3", mission_aware: false, mode: "authorization_details" },
    ]) {
      await withAudience(entry, async () => {
        const before = evidence.length;
        const { chain, leafKeys } = await buildChain();
        const res = await exchange({ subjectToken: present(chain), leafKeys });
        const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
        expect(res.status, JSON.stringify(body)).toBe(400);
        expect(body.error).toBe("invalid_target");
        expect(body.error_description).toMatch(/routed only to a Mission-aware Resource Server/);
        expect(body.access_token).toBeUndefined();
        expect(evidence.length).toBe(before);
      });
    }
  });

  it("mints the act-bearing token for an audience classified Mission-aware", async () => {
    const aware = {
      version: "xorg-3",
      mission_aware: true,
      mode: "authorization_details",
      mission_constraints_supported: ["max_amount"],
    };
    await withAudience(aware, async () => {
      const before = evidence.length;
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { access_token: string; scope?: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.scope).toBeUndefined();
      const { payload } = await jwtVerify(body.access_token, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
      expect(payload.act).toEqual({ iss: ISSUER, sub: "ap-agent" });
      expect(evidence.length).toBe(before + 1);
    });
  });
});

describe("error minimization on refusal (@spec cross-org-delegation#projection-exchange)", () => {
  it("returns byte-identical bodies for chain-verification failure, cnf mismatch, unmapped subject, and empty intersection", async () => {
    const { chain: chainA } = await buildChain(); // will be tampered to break verification
    const tampered = [chainA[0] as string, `${chainA[1]}x`]; // corrupt signature
    const resA = await exchange({ subjectToken: present(tampered), leafKeys: await newKeys() });

    const { chain: chainB } = await buildChain();
    const resB = await exchange({ subjectToken: present(chainB), leafKeys: await newKeys() }); // wrong key

    const { chain: chainC, leafKeys: leafC } = await buildChain({
      subject: { iss: "https://id.org1.test", sub: "unmapped-dana" },
    });
    const resC = await exchange({ subjectToken: present(chainC), leafKeys: leafC });

    crossOrgOptions.localCeiling = DISJOINT_CEILING;
    let resD: Response;
    try {
      const { chain: chainD, leafKeys: leafD } = await buildChain();
      resD = await exchange({ subjectToken: present(chainD), leafKeys: leafD });
    } finally {
      crossOrgOptions.localCeiling = FULL_CEILING;
    }

    const bodies = await Promise.all([resA, resB, resC, resD].map((r) => r.json()));
    for (const r of [resA, resB, resC, resD]) expect(r.status).toBe(400);
    for (const b of bodies) expect(b).toEqual({ error: "invalid_grant", error_description: "chain verification failed" });
  });
});

describe("origin-principal mapping hardening (@spec cross-domain#origin-principal-continuity, #539)", () => {
  const DEFAULT_MAPPING = crossOrgOptionsDefaultMapping();

  function crossOrgOptionsDefaultMapping() {
    return {
      id: "xorg-map",
      version: "v1",
      entries: [
        { origin: ORIGIN_SUBJECT, local_sub: LOCAL_SUB, observed_at: "2020-01-01T00:00:00Z", valid_until: FAR_EXPIRES_AT },
      ],
    };
  }

  it("refuses an ambiguous (duplicate) mapping entry for the same origin (invalid_grant)", async () => {
    crossOrgOptions.mappingPolicy = {
      id: "xorg-map",
      version: "v1",
      entries: [
        { origin: ORIGIN_SUBJECT, local_sub: "dup-a", observed_at: "2020-01-01T00:00:00Z", valid_until: FAR_EXPIRES_AT },
        { origin: ORIGIN_SUBJECT, local_sub: "dup-b", observed_at: "2020-01-01T00:00:00Z", valid_until: FAR_EXPIRES_AT },
      ],
    };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { error: string };
      expect(res.status).toBe(400);
      expect(body.error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.mappingPolicy = DEFAULT_MAPPING;
    }
  });

  it("refuses a disabled mapping entry (invalid_grant)", async () => {
    crossOrgOptions.mappingPolicy = {
      id: "xorg-map",
      version: "v1",
      entries: [
        { origin: ORIGIN_SUBJECT, local_sub: LOCAL_SUB, disabled: true, observed_at: "2020-01-01T00:00:00Z", valid_until: FAR_EXPIRES_AT },
      ],
    };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.mappingPolicy = DEFAULT_MAPPING;
    }
  });

  it("refuses a mapping stale beyond its own valid_until (invalid_grant)", async () => {
    crossOrgOptions.mappingPolicy = {
      id: "xorg-map",
      version: "v1",
      entries: [{ origin: ORIGIN_SUBJECT, local_sub: LOCAL_SUB, observed_at: "2020-01-01T00:00:00Z", valid_until: "2021-01-01T00:00:00Z" }],
    };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.mappingPolicy = DEFAULT_MAPPING;
    }
  });

  it("refuses a future-dated mapping observed_at (invalid_grant)", async () => {
    crossOrgOptions.mappingPolicy = {
      id: "xorg-map",
      version: "v1",
      entries: [{ origin: ORIGIN_SUBJECT, local_sub: LOCAL_SUB, observed_at: daysAfter(FAR_EXPIRES_AT, 151), valid_until: daysAfter(FAR_EXPIRES_AT, 181) }],
    };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.mappingPolicy = DEFAULT_MAPPING;
    }
  });
});

describe("origin-principal entitlement (@spec cross-domain#dual-axis, #539)", () => {
  // Captured inside each test (not at describe-collection time, before
  // beforeAll has run and populated crossOrgOptions).

  it("refuses when the entitlement resolver returns undefined (invalid_grant)", async () => {
    const saved = crossOrgOptions.entitlement;
    crossOrgOptions.entitlement = { resolve: async () => undefined };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.entitlement = saved;
    }
  });

  it("refuses when entitled is false (invalid_grant)", async () => {
    const saved = crossOrgOptions.entitlement;
    crossOrgOptions.entitlement = { resolve: async () => ({ entitled: false, observed_at: new Date().toISOString() }) };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.entitlement = saved;
    }
  });

  it("refuses when the entitlement observation is stale beyond entitlementStalenessBoundSeconds (invalid_grant)", async () => {
    const savedEntitlement = crossOrgOptions.entitlement;
    const savedBound = crossOrgOptions.entitlementStalenessBoundSeconds;
    crossOrgOptions.entitlement = {
      resolve: async () => ({ entitled: true, observed_at: new Date(Date.now() - 3_600_000).toISOString() }),
    };
    crossOrgOptions.entitlementStalenessBoundSeconds = 60;
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.entitlement = savedEntitlement;
      crossOrgOptions.entitlementStalenessBoundSeconds = savedBound;
    }
  });

  it("refuses when the entitlement resolver throws (invalid_grant)", async () => {
    const saved = crossOrgOptions.entitlement;
    crossOrgOptions.entitlement = {
      resolve: async () => {
        throw new Error("resolver unavailable");
      },
    };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    } finally {
      crossOrgOptions.entitlement = saved;
    }
  });

  it("clamps the minted token's exp to the entitlement observation's freshness horizon when tighter than the leaf/TTL bound", async () => {
    const savedEntitlement = crossOrgOptions.entitlement;
    const savedBound = crossOrgOptions.entitlementStalenessBoundSeconds;
    const observedAt = new Date().toISOString();
    crossOrgOptions.entitlement = { resolve: async () => ({ entitled: true, observed_at: observedAt }) };
    crossOrgOptions.entitlementStalenessBoundSeconds = 20;
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      const body = (await res.json()) as { access_token: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      const { payload } = await jwtVerify(body.access_token, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
      expect(payload.exp).toBeLessThanOrEqual(Math.floor(Date.parse(observedAt) / 1000) + 20);
    } finally {
      crossOrgOptions.entitlement = savedEntitlement;
      crossOrgOptions.entitlementStalenessBoundSeconds = savedBound;
    }
  });
});

/**
 * @spec cross-domain#dual-axis (#744) — the OPTIONAL action- and
 * resource-scoped grain of the entitlement observation. The chain delegates
 * READ + SCHEDULE and the local ceiling admits both, so every outcome below
 * is decided by the entitlement axis alone.
 */
describe("origin-principal entitlement authority narrowing (@spec cross-domain#dual-axis, #744)", () => {
  /** Run one exchange with `authority` on the entitlement observation. */
  async function exchangeWithAuthority(
    authority: Array<{ resource: string; actions: string[] }> | undefined,
  ): Promise<{ res: Response; body: { error?: string; authorization_details?: AuthorityEntry[] } }> {
    const saved = crossOrgOptions.entitlement;
    crossOrgOptions.entitlement = {
      resolve: async () => ({
        entitled: true,
        observed_at: new Date().toISOString(),
        ...(authority !== undefined ? { authority } : {}),
      }),
    };
    try {
      const { chain, leafKeys } = await buildChain();
      const res = await exchange({ subjectToken: present(chain), leafKeys });
      return { res, body: await res.json() };
    } finally {
      crossOrgOptions.entitlement = saved;
    }
  }

  it("mints the ceiling-intersected set unchanged when the observation carries no authority (audience-scoped grain)", async () => {
    const { res, body } = await exchangeWithAuthority(undefined);
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details?.flatMap((e) => e.actions)).toEqual([READ, SCHEDULE]);
  });

  it("mints the ceiling-intersected set unchanged when the entitlement authority covers every delegated action", async () => {
    const { res, body } = await exchangeWithAuthority([{ resource: RESOURCE, actions: [READ, SCHEDULE] }]);
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details?.flatMap((e) => e.actions)).toEqual([READ, SCHEDULE]);
  });

  it("narrows the minted set to the entitled actions, keeps the entry's constraints, and records the narrowed set as output_authority", async () => {
    const before = evidence.length;
    const { res, body } = await exchangeWithAuthority([{ resource: RESOURCE, actions: [READ] }]);
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details).toHaveLength(1);
    expect(body.authorization_details?.[0]?.actions).toEqual([READ]);
    // Entitlement narrows actions only: the ceiling's own constraints survive
    // (the amount as the projection normalizes it).
    // The Mission entry's amount, unchanged: the projection reads it from
    // mission_constraints (#1759), not back from a numeric argument range.
    expect(body.authorization_details?.[0]?.constraints?.max_amount).toEqual({ amount: "500.00", currency: "USD" });
    const record = evidence[evidence.length - 1] as CrossOrgDerivationRecord;
    expect(evidence.length).toBe(before + 1);
    expect(record.input_authority.flatMap((e) => e.actions)).toEqual(expect.arrayContaining([READ, SCHEDULE]));
    expect(record.output_authority).toEqual(body.authorization_details);
  });

  it("refuses when the entitlement authority covers none of the delegated resources (invalid_grant)", async () => {
    const { res, body } = await exchangeWithAuthority([{ resource: "https://unrelated.test", actions: [READ] }]);
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });

  it("refuses when the entitlement authority names the resource but no delegated action (invalid_grant)", async () => {
    const { res, body } = await exchangeWithAuthority([{ resource: RESOURCE, actions: ["storage:object.read"] }]);
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });

  it("matches the resource exactly: a prefix of the delegated resource entitles nothing (invalid_grant)", async () => {
    const { res, body } = await exchangeWithAuthority([{ resource: "https://api.org3.test/", actions: [READ, SCHEDULE] }]);
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });
});

describe("the served-capability report (@spec mission-base#lifecycle, D1460 T-F2, D1463)", () => {
  it("reports the cross-organization chain exchange served where its configuration is supplied, as this assembly's is", () => {
    expect(as.servedCapabilities.has("cross-org")).toBe(true);
  });
});
