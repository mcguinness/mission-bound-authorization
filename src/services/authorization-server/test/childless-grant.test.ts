/**
 * @spec child-delegation#fanout (#2096, D1406): a `children` grant whose
 * `max_children` or `max_child_depth` is 0 permits no child, and an entry that
 * permits no child carries no `children`. Derivation leaves such a grant out
 * before approval, presentation and commitment, on every path that reads the
 * ceiling: the inheriting returns of the delegation and children narrowing,
 * their lesser-value calculation, and the equality that retains an entry
 * where narrowing is not permitted. The recorded entry, its commitment and the
 * issued token agree; each keeps `max_depth` and `allowed_delegates`, and child
 * creation under it is refused `delegation_not_permitted`. A deployment-defined
 * type's entry is left to its own definition.
 *
 * (#2096, D1407) A second derivation over an already-derived set, given that
 * set's provenance as a Template dispatch and a governed activation give it,
 * never restores a `delegation` or `children` grant the set lacks: a further
 * ceiling's grant is not inherited there, so the second result stays a subset
 * of the first. A client proposal's omission still inherits.
 */

import { type Server } from "node:http";
import {
  authorityHash,
  canonicalize,
  isSubsetSet,
  type JsonValue,
  NARROWING_UNDECLARED,
  type NarrowingDeclaration,
} from "@mission/core";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, CANONICAL_RESOURCE, DERIVATION_POLICY } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { approvalDerivationRendering } from "../src/adapters/provider.js";
import {
  ApprovalSessionStore,
  type AuthorityEntry,
  buildAuthorizationServer,
  type BuiltAs,
  ChildDelegationError,
  createChildMission,
  deriveAuthoritySetWithProvenance,
  MissionKernel,
  type MissionRecord,
  resolvedAnchors,
  validateMissionIntent,
  validateMissionResourceAccessSchema,
} from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const ISS = "https://as.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const now = () => new Date("2026-07-01T00:00:00Z");

/** The demo policy with the payments entries' `children` grant replaced. */
const policyWith = (children: Record<string, unknown>) => ({
  ...DERIVATION_POLICY,
  ceiling: DERIVATION_POLICY.ceiling.map((e) =>
    e.resource === RESOURCE && e.delegation ? { ...e, delegation: { ...e.delegation, children } } : e,
  ),
});
const ZERO_CHILDREN = policyWith({ max_children: 0, max_child_depth: 2, allowed_child_actors: [{ sub_profile: "ai_agent" }] });
const ZERO_DEPTH = policyWith({ max_children: 5, max_child_depth: 0 });
/** The demo policy with the payments entries granting no delegation at all. */
const NO_DELEGATION = {
  ...DERIVATION_POLICY,
  ceiling: DERIVATION_POLICY.ceiling.map((e) => {
    if (e.resource !== RESOURCE) return e;
    const { delegation: _none, ...rest } = e;
    return rest;
  }),
};

/** A read entry restating the ceiling's Common Constraints, with an optional delegation. */
const readEntry = (delegation?: Record<string, unknown>): AuthorityEntry =>
  ({
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    ...(delegation ? { delegation } : {}),
  }) as AuthorityEntry;

const intent = () =>
  validateMissionIntent(JSON.stringify({ goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT }));

let statusKey: CryptoKey;
let seq = 0;

const kernelFor = (policy: typeof DERIVATION_POLICY, narrowing?: NarrowingDeclaration) =>
  new MissionKernel({
    issuer: ISS,
    policy: policy as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(policy.ceiling, ["parent-agent"], ["bob"]),
    statusKey,
    statusKid: "as-status",
    now,
    actorProfiles: aiAgents("subagent-extractor"),
    ...(narrowing ? { narrowing } : {}),
  });

const approve = (kernel: MissionKernel, proposedAuthority?: AuthorityEntry[]) =>
  kernel.approve({
    intent: intent(),
    ...(proposedAuthority ? { proposedAuthority } : {}),
    subject: { iss: ISS, sub: "alice" },
    approver: { iss: ISS, sub: "bob" },
    clientId: "parent-agent",
    approvalEventId: `apev-childless-${seq++}`,
  });

/**
 * Why creating a child under `record` is refused, or undefined when it is
 * created. The child's proposal must derive within the parent's entry, so the
 * subset proof passes and the children grant decides.
 */
const childRefusal = (kernel: MissionKernel, record: MissionRecord, proposal: AuthorityEntry = readEntry()): string | undefined => {
  try {
    createChildMission(kernel, {
      parentId: record.id,
      intent: intent(),
      proposedAuthority: [proposal],
      childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
    });
    return undefined;
  } catch (e) {
    expect(e).toBeInstanceOf(ChildDelegationError);
    return (e as ChildDelegationError).reason;
  }
};

/**
 * The recorded entries at the payments resource carry no `children` and keep
 * the ceiling's ordinary delegation; the commitment is over exactly them; each
 * meets the published schema; the approval rendering shows no child grant;
 * and a child is refused `delegation_not_permitted`.
 */
const expectChildless = (kernel: MissionKernel, record: MissionRecord, childProposal?: AuthorityEntry) => {
  const entries = record.authority_set.filter((e) => e.resource === RESOURCE);
  expect(entries.length).toBeGreaterThan(0);
  for (const e of entries) {
    const delegation = e.delegation as Record<string, unknown>;
    expect(delegation.children, "the childless grant is left out").toBeUndefined();
    expect(delegation.max_depth, "ordinary delegation is kept").toBe(2);
    expect(delegation.allowed_delegates).toEqual([{ sub_profile: "ai_agent" }]);
    expect(validateMissionResourceAccessSchema(e as never), "the recorded entry meets the published schema").toBeUndefined();
  }
  expect(canonicalize(record.authority_set as unknown as JsonValue)).not.toContain('"children"');
  expect(resolvedAnchors(record).authority_hash).toBe(authorityHash(ISS, record.authority_set as unknown as JsonValue[]));
  const rendered = approvalDerivationRendering({
    limit: kernel.resolveDerivationLimit(undefined),
    deploymentCeiling: kernel.resolveDerivationLimit(undefined),
    authority: record.authority_set,
    held: () => undefined,
    progressive: false,
  });
  expect(rendered.children, "the approval presents no child grant").toEqual([]);
  expect(childRefusal(kernel, record, childProposal)).toBe("delegation_not_permitted");
};

beforeAll(async () => {
  statusKey = (await generateKeyPair("ES256")).privateKey;
});

describe("derivation leaves out a children grant that permits no child (@spec child-delegation#fanout, #2096, D1406)", () => {
  it("a configured max_children of 0 with no proposal: the configured mapping derives each entry without it", () => {
    const kernel = kernelFor(ZERO_CHILDREN);
    expectChildless(kernel, approve(kernel));
  });

  it("a configured max_child_depth of 0 under a proposal naming no delegation: the entry inherits the ceiling's delegation without it", () => {
    const kernel = kernelFor(ZERO_DEPTH);
    expectChildless(kernel, approve(kernel, [readEntry()]));
  });

  it("a configured zero under a proposal whose delegation names no children: the entry inherits no grant", () => {
    const kernel = kernelFor(ZERO_CHILDREN);
    expectChildless(kernel, approve(kernel, [readEntry({ max_depth: 2 })]));
  });

  it("a configured zero under a proposal naming a positive children grant: the lesser value permits no child, so none is recorded", () => {
    const kernel = kernelFor(ZERO_CHILDREN);
    expectChildless(kernel, approve(kernel, [readEntry({ max_depth: 2, children: { max_children: 2 } })]));
  });

  it("a zero a proposal carries under a positive ceiling grant: the lesser value permits no child, so none is recorded", () => {
    const kernel = kernelFor(DERIVATION_POLICY);
    // A child proposal naming no grant would inherit the ceiling's, wider than this parent's.
    const zero = readEntry({ max_depth: 2, children: { max_children: 0, max_child_depth: 2 } });
    expectChildless(kernel, approve(kernel, [zero]), zero);
  });

  it("where narrowing is not declared: the configured mapping retains each entry without the grant, and a proposal restating that entry is retained", () => {
    const kernel = kernelFor(ZERO_CHILDREN, NARROWING_UNDECLARED);
    const mapped = approve(kernel);
    // Where narrowing is not declared, a child's proposal is retained only when it equals a ceiling entry.
    // The recorded entry without what approval attaches: the ceiling entry as derivation reads it.
    const [entry] = [mapped.authority_set[0] as AuthorityEntry].map(
      ({ capability_sources: _s, resource_contract: _c, ...e }) => e as AuthorityEntry,
    );
    expectChildless(kernel, mapped, entry);
    expectChildless(kernel, approve(kernel, [entry as AuthorityEntry]), entry);
  });

  it("the derivation reads a positive grant unchanged, and a child is created under it", () => {
    const kernel = kernelFor(DERIVATION_POLICY);
    const record = approve(kernel, [readEntry()]);
    expect((record.authority_set[0]?.delegation as Record<string, unknown>).children).toEqual(
      (DERIVATION_POLICY.ceiling[0].delegation as Record<string, unknown>).children,
    );
    expect(childRefusal(kernel, record)).toBeUndefined();
  });

  it("an entry of a deployment-defined type keeps its own delegation, a zero included, byte for byte (@spec mission#other-types)", () => {
    const TYPE = "urn:example:childless:records";
    const own = { type: TYPE, resource: RESOURCE, actions: ["payments:invoice.read"], delegation: { max_depth: 1, children: { max_children: 0 } } };
    const derived = deriveAuthoritySetWithProvenance(
      intent(),
      { ...DERIVATION_POLICY, ceiling: [...DERIVATION_POLICY.ceiling, own as never] } as never,
      [own as never],
      undefined,
      undefined,
      undefined,
      undefined,
      { [TYPE]: { metadata: { schema: { type: "object" } }, validate: () => undefined } } as never,
    );
    expect(derived.entries.map((e) => canonicalize(e as unknown as JsonValue))).toEqual([canonicalize(own as JsonValue)]);
  });
});

describe("a second derivation never restores a grant its already-derived proposal lacks (@spec child-delegation#fanout, #2096, D1407)", () => {
  /** A further ceiling, as a template's or a governed root's, granting a child under a limit of 3. */
  const FURTHER = {
    policy_version: "further",
    ceiling: [readEntry({ max_depth: 2, allowed_delegates: [{ sub_profile: "ai_agent" }], children: { max_children: 3, max_child_depth: 2 } })],
  };
  /**
   * Derive under `policy`, then re-derive that set under FURTHER with its
   * provenance, as dispatch and activation do; `check` reads the entries
   * before the second is compared with the first.
   */
  const twice = (policy: typeof DERIVATION_POLICY, check: (first: AuthorityEntry[], second: AuthorityEntry[]) => void) => {
    const first = deriveAuthoritySetWithProvenance(intent(), policy as never, [readEntry()]);
    const second = deriveAuthoritySetWithProvenance(intent(), FURTHER, first.entries, first.provenance, first.childActorProvenance);
    expect(first.entries.length).toBeGreaterThan(0);
    expect(second.entries.length).toBeGreaterThan(0);
    check(first.entries, second.entries);
    expect(isSubsetSet(second.entries, first.entries), "the second derivation is a subset of the first").toBe(true);
  };
  const delegationOf = (e: AuthorityEntry) => e.delegation as Record<string, unknown> | undefined;

  for (const [name, policy] of [
    ["a max_children of 0", ZERO_CHILDREN],
    ["a max_child_depth of 0", ZERO_DEPTH],
  ] as const) {
    it(`first under ${name}, then under a ceiling granting 3: the second carries no children and keeps the ordinary delegation`, () => {
      twice(policy, (first, second) => {
        for (const e of [...first, ...second]) {
          expect(delegationOf(e)?.children, "no child grant reappears").toBeUndefined();
          expect(delegationOf(e)?.max_depth).toBe(2);
          expect(delegationOf(e)?.allowed_delegates).toEqual([{ sub_profile: "ai_agent" }]);
        }
      });
    });
  }

  it("first under a policy granting no delegation, then under a ceiling granting it: the second carries none", () => {
    twice(NO_DELEGATION, (first, second) => {
      for (const e of [...first, ...second]) expect(e.delegation).toBeUndefined();
    });
  });

  it("first under the policy's positive grant, then under 3: the lesser value, with the first's child actors", () => {
    twice(DERIVATION_POLICY, (_first, second) => {
      for (const e of second) {
        expect(delegationOf(e)?.children).toEqual({ max_children: 3, max_child_depth: 2, allowed_child_actors: [{ sub_profile: "ai_agent" }] });
      }
    });
  });

  it("a client proposal naming no grant still inherits the ceiling's, delegation and children both", () => {
    const { entries } = deriveAuthoritySetWithProvenance(intent(), FURTHER, [readEntry()]);
    expect(entries.map(delegationOf)).toEqual([FURTHER.ceiling[0]?.delegation]);
    const named = deriveAuthoritySetWithProvenance(intent(), FURTHER, [readEntry({ max_depth: 1 })]);
    expect(delegationOf(named.entries[0] as AuthorityEntry)?.children).toEqual({ max_children: 3, max_child_depth: 2 });
  });
});

const PORT = 14990;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const CLIENT = "childless-agent";
const SESSIONS = new ApprovalSessionStore();
const HTTP_POLICY = { ...ZERO_CHILDREN, ceiling: ZERO_CHILDREN.ceiling.map((e) => (e.resource === RESOURCE ? { ...e, resource: CANONICAL_RESOURCE } : e)) };

describe("a Mission approved under a configured zero: the record, its commitment and the issued tokens agree (@spec child-delegation#fanout, #2096, D1406)", () => {
  let as: BuiltAs;
  let server: Server;
  let clientKey: CryptoKey;
  let dpop: CryptoKeyPair;

  beforeAll(async () => {
    const keys = await generateKeyPair("ES256", { extractable: true });
    clientKey = keys.privateKey;
    dpop = await generateKeyPair("ES256", { extractable: true });
    as = await buildAuthorizationServer({
      issuer: ISSUER,
      allowHeadlessAdjudication: true,
      serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
      approvalSessions: SESSIONS,
      derivationPolicy: HTTP_POLICY,
      authoritySources: {
        ...AUTHORITY_SOURCES,
        entries: AUTHORITY_SOURCES.entries.map((e) =>
          e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT], ceiling: HTTP_POLICY.ceiling } : e,
        ),
      },
      approvalFloor: APPROVAL_FLOOR,
      testClients: [
        {
          client_id: CLIENT,
          grant_types: ["authorization_code", "refresh_token", TOKEN_EXCHANGE_GRANT_TYPE],
          response_types: ["code"],
          redirect_uris: [REDIRECT_URI],
          token_endpoint_auth_method: "private_key_jwt",
          token_endpoint_auth_signing_alg: "ES256",
          jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
          authorization_details_types: ["mission_resource_access"],
        },
      ],
    } as never);
    server = as.provider.listen(PORT);
  });

  afterAll(() => {
    server?.close();
  });

  const clientAssertion = () =>
    new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
      .setIssuer(CLIENT)
      .setSubject(CLIENT)
      .setAudience(ISSUER)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(clientKey);

  const dpopProof = async (extra: Record<string, unknown> = {}) =>
    new SignJWT({ htm: "POST", htu: `${ISSUER}/token`, jti: crypto.randomUUID(), iat: Math.floor(Date.now() / 1000), ...extra })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
      .sign(dpop.privateKey);

  type TokenBody = { access_token?: string; error?: string; error_description?: string };
  const token = async (params: Record<string, string>): Promise<{ status: number; body: TokenBody }> => {
    const send = async (extra: Record<string, unknown> = {}) =>
      fetch(`${ISSUER}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(extra) },
        body: new URLSearchParams({
          ...params,
          client_assertion: await clientAssertion(),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
    let res = await send();
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send({ nonce });
    return { status: res.status, body: (await res.json()) as TokenBody };
  };

  const detailsOf = (jwt: string | undefined) =>
    decodeJwt(jwt as string).authorization_details as Array<{ resource: string; delegation?: Record<string, unknown> }>;

  /** PAR, approval and the code grant for a read entry naming no delegation. */
  const mission = async (): Promise<{ id: string; accessToken: string }> => {
    const jar = new Map<string, string>();
    const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    const keep = (res: Response) => {
      for (const c of res.headers.getSetCookie()) {
        const [k, ...v] = (c.split(";")[0] as string).split("=");
        jar.set(k as string, v.join("="));
      }
    };
    const verifier = "childless-verifier-0123456789-0123456789-0123456789";
    const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
    const par = await fetch(`${ISSUER}/request`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: CLIENT,
        response_type: "code",
        redirect_uri: REDIRECT_URI,
        resource: CANONICAL_RESOURCE,
        code_challenge: challenge,
        code_challenge_method: "S256",
        login_hint: "alice",
        mission_intent: JSON.stringify({
          intent: { goal: "Read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
        }),
        authorization_details: JSON.stringify([{ ...readEntry(), resource: CANONICAL_RESOURCE }]),
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    const parBody = (await par.json()) as { request_uri?: string };
    expect(par.status, JSON.stringify(parBody)).toBe(201);
    let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: parBody.request_uri as string })}`, {
      redirect: "manual",
    });
    keep(res);
    let location = res.headers.get("location") as string;
    const uid = location.split("/interaction/")[1] as string;
    const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookie()), "content-type": "application/json" };
    const render_revision = await renderedRevision(ISSUER, uid, headers);
    res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({ decision: "approve", render_revision }),
    });
    keep(res);
    location = res.headers.get("location") as string;
    while (location?.startsWith(ISSUER)) {
      res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
      keep(res);
      location = res.headers.get("location") as string;
    }
    const code = new URL(location).searchParams.get("code") as string;
    const issued = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
      resource: CANONICAL_RESOURCE,
    });
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const claims = decodeJwt(issued.body.access_token as string) as { mission: { id: string } };
    return { id: claims.mission.id, accessToken: issued.body.access_token as string };
  };

  it("the approved record carries no children, its commitment is over that set, and the code grant's token and a narrowing exchange's carry the recorded delegation", async () => {
    const m = await mission();
    const record = as.kernel.get(m.id) as MissionRecord;
    const recorded = record.authority_set.filter((e) => e.resource === CANONICAL_RESOURCE);
    expect(recorded.length).toBeGreaterThan(0);
    for (const e of recorded) {
      expect((e.delegation as Record<string, unknown>).children).toBeUndefined();
      expect((e.delegation as Record<string, unknown>).max_depth).toBe(2);
    }
    expect(resolvedAnchors(record).authority_hash).toBe(authorityHash(ISSUER, record.authority_set as unknown as JsonValue[]));
    const recordedDelegations = recorded.map((e) => e.delegation);
    const issuedDelegations = (jwt: string | undefined) =>
      detailsOf(jwt)
        .filter((e) => e.resource === CANONICAL_RESOURCE)
        .map((e) => e.delegation);
    expect(issuedDelegations(m.accessToken)).toEqual(recordedDelegations);
    for (const e of detailsOf(m.accessToken)) expect(validateMissionResourceAccessSchema(e as never)).toBeUndefined();
    const exchanged = await token({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: m.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: CANONICAL_RESOURCE,
    });
    expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
    expect(issuedDelegations(exchanged.body.access_token)).toEqual(recordedDelegations);
  });
});
