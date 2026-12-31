/**
 * @spec resource-access#resource-contract, resource-access#entry-validation,
 * mission#other-types (D1494): one rule for an entry's `actions` wherever a
 * resource contract is read, at a new approval (assembly, a proposed
 * reference) and for carried authority. A contract covers operations, and an
 * entry of the operation-based type, `mission_resource_access`, names the
 * operations it grants in `actions`. Such an entry at a resource a declaration
 * covers, or carrying `resource_contract`, that names no action (`actions`
 * absent or empty) is refused `invalid_authorization_details`: never a crash,
 * and never a contract attached to an entry it defines nothing of.
 *
 * An entry of an independently defined type may omit `actions` (RFC 9396
 * Section 2.2), and its members are its own type's, never Resource Access's
 * (#2019 review): the contract readers leave such an entry as it stands, and
 * neither refuse it nor crash on it.
 *
 * Every case reads the shipped declarations, which cover the payments
 * resource and require a reference there, so assembly records the current
 * contract in an entry that carries none.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
  APPROVAL_FLOOR,
  AUTHORITY_SOURCES,
  CANONICAL_RESOURCE,
  currentContractRef,
  DERIVATION_POLICY,
  PROGRESSIVE_PROFILE,
  RESOURCE_CONTRACTS,
} from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, MissionKernel, unclassifiedActions, validateMissionIntent } from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { IntentError } from "../src/kernel/intent.js";
import {
  adjudicateDrawdown,
  assembledCeilingOffer,
  type CeilingConsent,
  type ProgressiveDrawdownOptions,
  progressiveFromProfile,
} from "../src/kernel/progressive.js";
import { assembleResourceContracts, assertCarriedContractsResolvable, assertProposedContractsCurrent } from "../src/kernel/resource-contract.js";
import type { AuthorityEntry } from "../src/kernel/types.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

const RESOURCE = CANONICAL_RESOURCE;
/** A resource no declaration covers. */
const UNCONTRACTED = "http://localhost:4499/mcp";
const NOW = new Date("2026-11-02T12:00:00Z"); // date-literal: controlled-clock
const CURRENT = currentContractRef({ resource: RESOURCE, actions: ["payments:invoice.read"] });
const OTHER_TYPE = "https://x.example/types/keyed-voucher";

const entry = (over: Record<string, unknown>): AuthorityEntry => ({ type: "mission_resource_access", resource: RESOURCE, ...over }) as unknown as AuthorityEntry;
const ABSENT = entry({});
const EMPTY = entry({ actions: [] });

/** What a reader did: refused with an IntentError's code, threw something else, or returned. */
function outcomeOf(fn: () => unknown): { refused: string } | { threw: string } | { returned: unknown } {
  try {
    return { returned: fn() };
  } catch (e) {
    return e instanceof IntentError ? { refused: e.code } : { threw: (e as Error).name };
  }
}

describe("an operation-based entry naming no action where a resource contract applies is refused invalid_authorization_details (@spec resource-access#resource-contract, D1494)", () => {
  it("is the shipped configuration's premise: the payments resource is covered and requires a reference", () => {
    expect(CURRENT).toBeDefined();
    expect(RESOURCE_CONTRACTS.forEntry({ resource: RESOURCE, actions: ["payments:invoice.read"] })).toEqual({ current: [CURRENT], required: true });
  });

  it("at a new approval's assembly, absent and empty actions are refused, where a reference would otherwise be recorded", () => {
    expect({
      absent: outcomeOf(() => assembleResourceContracts([ABSENT], RESOURCE_CONTRACTS)),
      empty: outcomeOf(() => assembleResourceContracts([EMPTY], RESOURCE_CONTRACTS)),
    }).toEqual({ absent: { refused: "invalid_authorization_details" }, empty: { refused: "invalid_authorization_details" } });
  });

  it("for carried authority, an entry carrying a reference with absent or empty actions is refused, never resolved for no action", () => {
    expect({
      absent: outcomeOf(() => assertCarriedContractsResolvable([entry({ resource_contract: CURRENT })], RESOURCE_CONTRACTS, NOW)),
      empty: outcomeOf(() => assertCarriedContractsResolvable([entry({ actions: [], resource_contract: CURRENT })], RESOURCE_CONTRACTS, NOW)),
    }).toEqual({ absent: { refused: "invalid_authorization_details" }, empty: { refused: "invalid_authorization_details" } });
  });

  it("at a proposal's intake, a proposed reference on an entry with absent or empty actions is refused", () => {
    expect({
      absent: outcomeOf(() => assertProposedContractsCurrent([entry({ resource_contract: CURRENT })], RESOURCE_CONTRACTS)),
      empty: outcomeOf(() => assertProposedContractsCurrent([entry({ actions: [], resource_contract: CURRENT })], RESOURCE_CONTRACTS)),
    }).toEqual({ absent: { refused: "invalid_authorization_details" }, empty: { refused: "invalid_authorization_details" } });
  });

  it("an entry whose actions is a string, not an array, names no action: refused at assembly, for carried authority and at a proposal's intake", () => {
    const named = "payments:invoice.read";
    expect({
      assembly: outcomeOf(() => assembleResourceContracts([entry({ actions: named })], RESOURCE_CONTRACTS)),
      carried: outcomeOf(() => assertCarriedContractsResolvable([entry({ actions: named, resource_contract: CURRENT })], RESOURCE_CONTRACTS, NOW)),
      intake: outcomeOf(() => assertProposedContractsCurrent([entry({ actions: named, resource_contract: CURRENT })], RESOURCE_CONTRACTS)),
    }).toEqual({
      assembly: { refused: "invalid_authorization_details" },
      carried: { refused: "invalid_authorization_details" },
      intake: { refused: "invalid_authorization_details" },
    });
  });

  it("control: an entry naming an action is assembled the current reference and resolves when carried", () => {
    const read = entry({ actions: ["payments:invoice.read"] });
    expect(assembleResourceContracts([read], RESOURCE_CONTRACTS)).toEqual([{ ...read, resource_contract: CURRENT }]);
    expect(outcomeOf(() => assertCarriedContractsResolvable([{ ...read, resource_contract: CURRENT } as AuthorityEntry], RESOURCE_CONTRACTS, NOW))).toEqual({
      returned: undefined,
    });
  });

  it("control: at a resource no declaration covers, carrying no reference, the contract readers leave the entry to the type's own validation", () => {
    const uncontracted = entry({ resource: UNCONTRACTED, actions: [] });
    expect(assembleResourceContracts([uncontracted], RESOURCE_CONTRACTS)).toEqual([uncontracted]);
    expect(outcomeOf(() => assertCarriedContractsResolvable([uncontracted], RESOURCE_CONTRACTS, NOW))).toEqual({ returned: undefined });
  });
});

describe("an entry of another type naming no action is left as it stands by the contract readers (@spec mission#other-types, RFC 9396 Section 2.2, D1494)", () => {
  it("is neither refused nor crashed on, and no contract is recorded in it, at assembly, for carried authority and at intake", () => {
    const absent = { type: OTHER_TYPE, resource: RESOURCE } as unknown as AuthorityEntry;
    const empty = { type: OTHER_TYPE, resource: RESOURCE, actions: [] } as unknown as AuthorityEntry;
    const read = (other: AuthorityEntry) => ({
      assembled: outcomeOf(() => assembleResourceContracts([other], RESOURCE_CONTRACTS)),
      carried: outcomeOf(() => assertCarriedContractsResolvable([other], RESOURCE_CONTRACTS, NOW)),
      proposed: outcomeOf(() => assertProposedContractsCurrent([other], RESOURCE_CONTRACTS)),
    });
    expect({ absent: read(absent), empty: read(empty) }).toEqual({
      absent: { assembled: { returned: [absent] }, carried: { returned: undefined }, proposed: { returned: undefined } },
      empty: { assembled: { returned: [empty] }, carried: { returned: undefined }, proposed: { returned: undefined } },
    });
  });
});

describe("the other readers of actions an entry of another type naming no action reaches before any approval fail closed (@spec mission#other-types, D1494)", () => {
  const absent = { type: OTHER_TYPE, resource: RESOURCE } as unknown as AuthorityEntry;
  const empty = { type: OTHER_TYPE, resource: RESOURCE, actions: [] } as unknown as AuthorityEntry;
  const read = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } } as unknown as AuthorityEntry;

  it("@spec approval-governance#governed-policy-activation (step 7): a governed activation's classification reads an entry naming no action as unclassified, never as one with no unknown action", () => {
    const classification = { standard: ["payments:invoice.read"] };
    expect({
      absent: outcomeOf(() => unclassifiedActions([[read, absent]], classification).length > 0),
      empty: outcomeOf(() => unclassifiedActions([[read, empty]], classification).length > 0),
      control: outcomeOf(() => unclassifiedActions([[read]], classification)),
    }).toEqual({ absent: { returned: true }, empty: { returned: true }, control: { returned: [] } });
  });

  it("@spec progressive#ceiling-test: a drawdown adjudication answers out_of_ceiling for an Expansion request carrying an entry naming no action, which no consented ceiling holds, never a crash", async () => {
    const ISS = "https://as.test";
    const at = new Date("2026-07-01T00:00:00Z"); // date-literal: controlled-clock
    const ceiling = DERIVATION_POLICY.ceiling.filter((e) => e.resource === RESOURCE) as unknown as AuthorityEntry[];
    const kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["parent-agent"], ["bob"]),
      statusKey: (await generateKeyPair("ES256")).privateKey,
      statusKid: "as-status",
      now: () => at,
      activationPolicies: {
        "drawdown-std": { version: "1", content_type: "application/json", content: JSON.stringify({ max_added_actions: 1, ceiling_review_cadence_s: 30 * 86400 }) },
      },
    });
    const predecessor = kernel.approve({
      intent: validateMissionIntent(JSON.stringify({ goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: "2027-01-01T00:00:00Z" }), { now: at }), // date-literal: controlled-clock
      proposedAuthority: [read],
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "parent-agent",
      approvalEventId: "pred-d1494",
      ceiling: assembledCeilingOffer({ authority_ceiling: ceiling, drawdown_policy: { id: "drawdown-std", version: "1" } }, kernel.resourceContracts()) as never,
    });
    const options: ProgressiveDrawdownOptions = { chainRateBound: { maxDrawdowns: 5, windowSeconds: 3600 }, actionClasses: { "payments:invoice.read": "consequential_read" } };
    const adjudicate = (requested: AuthorityEntry[]) =>
      outcomeOf(() => adjudicateDrawdown(kernel, options, { predecessor, requested, isCrossDomain: () => false, writeSeparation: { holdsRole: (sub: string) => sub === "bob", classification: APPROVAL_FLOOR.classification } }).outcome);
    expect({ absent: adjudicate([read, absent]), empty: adjudicate([read, empty]) }).toEqual({
      absent: { returned: "out_of_ceiling" },
      empty: { returned: "out_of_ceiling" },
    });
  });
});

describe("a Progressive Expansion carrying an entry of another type naming no action, at the token endpoint (@spec progressive#ceiling-test, mission#other-types, D1494)", () => {
  const CLIENT = "other-type-drawdown-agent";
  const REDIRECT_URI = "http://localhost:9999/cb";
  const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
  /** A deployment-defined type keyed by `resource`, whose definition admits an entry naming no action (RFC 9396 Section 2.2). */
  const keyed = { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true };
  const ABSENT_AT = { type: OTHER_TYPE, resource: UNCONTRACTED };
  const EMPTY_AT = { type: OTHER_TYPE, resource: UNCONTRACTED, actions: [] };
  const READ = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } };
  /** The ceiling Bob consents for Alice: the payments read entry of the derivation policy. */
  const OFFER: CeilingConsent = {
    authority_ceiling: DERIVATION_POLICY.ceiling.filter((e) => e.resource === RESOURCE).slice(0, 1) as unknown as AuthorityEntry[],
    drawdown_policy: { id: "drawdown-std", version: "1" },
  };
  const PUBLISHED = progressiveFromProfile(PROGRESSIVE_PROFILE);
  const sessions = new ApprovalSessionStore();
  let server: Server;
  let issuer: string;
  let as: BuiltAs;
  let clientKey: CryptoKey;
  let dpop: CryptoKeyPair;
  let seq = 0;

  beforeAll(async () => {
    server = createServer();
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const keys = await generateKeyPair("ES256", { extractable: true });
    clientKey = keys.privateKey;
    dpop = await generateKeyPair("ES256", { extractable: true });
    const ceiling = [...DERIVATION_POLICY.ceiling, ABSENT_AT, EMPTY_AT];
    as = await buildAuthorizationServer({
      issuer,
      approvalSessions: sessions,
      serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
      activationPolicies: PUBLISHED.policies,
      progressive: { ...PUBLISHED.options, ceilingOffer: () => OFFER },
      additionalAuthorizationDetailsTypes: { [OTHER_TYPE]: keyed },
      derivationPolicy: { ...DERIVATION_POLICY, ceiling },
      authoritySources: {
        ...AUTHORITY_SOURCES,
        entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT], ceiling } : e)),
      },
      testClients: [
        {
          client_id: CLIENT,
          grant_types: ["authorization_code", "refresh_token", DEFERRED_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE],
          response_types: ["code"],
          redirect_uris: [REDIRECT_URI],
          token_endpoint_auth_method: "private_key_jwt",
          token_endpoint_auth_signing_alg: "ES256",
          jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
          authorization_details_types: ["mission_resource_access", OTHER_TYPE],
        },
      ],
    } as never);
    server.on("request", as.provider.callback());
  });

  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
    controlledClock.restore();
  });

  const clientAuth = async () => ({
    client_assertion: await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
      .setIssuer(CLIENT)
      .setSubject(CLIENT)
      .setAudience(issuer)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(clientKey),
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  });

  /** POST /token as the client with a DPoP proof, retrying once with a server nonce: the status and the body, JSON where it parses. */
  async function token(params: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
    const send = async (nonce?: string) =>
      fetch(`${issuer}/token`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await new SignJWT({ htm: "POST", htu: `${issuer}/token`, ...(nonce ? { nonce } : {}) })
            .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
            .setIssuedAt()
            .setJti(crypto.randomUUID())
            .sign(dpop.privateKey),
        },
        body: new URLSearchParams({ ...params, ...(await clientAuth()) }).toString(),
      });
    let res = await send();
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send(nonce);
    const text = await res.text();
    try {
      return { status: res.status, body: JSON.parse(text) as Record<string, unknown> };
    } catch {
      return { status: res.status, body: { text: text.slice(0, 80) } };
    }
  }

  /** Bob's approval for Alice of a read, consenting the read-only payments ceiling: the Mission's access token. */
  async function predecessor(): Promise<string> {
    const jar = new Map<string, string>();
    const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    const keep = (res: Response) => {
      for (const c of res.headers.getSetCookie()) {
        const [pair] = c.split(";");
        const eq = (pair as string).indexOf("=");
        jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
      }
    };
    const verifier = `other-type-drawdown-verifier-0123456789-0123456789-${seq++}`;
    const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
    const par = await fetch(`${issuer}/request`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: CLIENT,
        response_type: "code",
        redirect_uri: REDIRECT_URI,
        resource: RESOURCE,
        code_challenge: challenge,
        code_challenge_method: "S256",
        mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT } }),
        authorization_details: JSON.stringify([READ]),
        ...(await clientAuth()),
      }).toString(),
    });
    const parBody = (await par.json()) as Record<string, unknown>;
    expect(par.status, JSON.stringify(parBody)).toBe(201);
    let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: String(parBody.request_uri) })}`, { redirect: "manual" });
    keep(res);
    let location = res.headers.get("location") ?? "";
    const uid = location.split("/interaction/")[1] as string;
    const headers = { ...floorApprovalHeaders(sessions, uid, cookie(), { sub: "bob", subject: "alice" }), "content-type": "application/json" };
    const render_revision = await renderedRevision(issuer, uid, headers);
    res = await fetch(`${issuer}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({ decision: "approve", render_revision, ...(assembledCeilingOffer(OFFER, as.kernel.resourceContracts()) ?? OFFER) }),
    });
    keep(res);
    location = res.headers.get("location") ?? "";
    while (location.startsWith(issuer)) {
      res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
      keep(res);
      location = res.headers.get("location") ?? "";
    }
    const code = new URL(location).searchParams.get("code");
    expect(code, location).toBeTruthy();
    const issued = await token({ grant_type: "authorization_code", code: code as string, redirect_uri: REDIRECT_URI, code_verifier: verifier, resource: RESOURCE });
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const mission = as.kernel.get((decodeJwt(issued.body.access_token as string) as { mission: { id: string } }).mission.id);
    expect([mission?.subject.sub, mission?.authority_ceiling?.length]).toEqual(["alice", 1]);
    return issued.body.access_token as string;
  }

  it("answers the request outside the consented ceiling, as the deployment's beyond_ceiling selects (a fresh human approval), never a 500 and never a policy drawdown", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, entry] of [
      ["absent actions", ABSENT_AT],
      ["empty actions", EMPTY_AT],
    ] as const) {
      const before = as.kernel.allMissions().length;
      const opened = await token({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: await predecessor(),
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        creation_request_id: crypto.randomUUID(),
        completion_mode: "deferred",
        mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices and vouchers", target_resources: [RESOURCE, UNCONTRACTED], expires_at: EXPIRES_AT } }),
        authorization_details: JSON.stringify([READ, entry]),
      });
      const code = opened.body.deferral_code as string | undefined;
      outcomes[label] = {
        answer: [opened.status, opened.body.error ?? opened.body.text],
        fallback: code ? as.expansionDeferrals.disclosure(code)?.drawdown_fallback : undefined,
        created: as.kernel.allMissions().length - before - 1,
      };
    }
    const freshApproval = { answer: [400, "authorization_pending"], fallback: "beyond_ceiling", created: 0 };
    expect(PUBLISHED.options.beyondCeiling).toBe("fresh_approval");
    expect(outcomes).toEqual({ "absent actions": freshApproval, "empty actions": freshApproval });
  });
});
