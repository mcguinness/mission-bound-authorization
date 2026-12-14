/**
 * @spec resource-access#resource-contract, resource-access#subset step 4,
 * mission#introspection, issuance-grant#effective-set-projection (#249,
 * D553): the `resource_contract` reference through the real authorization
 * server over the shipped configuration. A proposal carrying the payments
 * contract's current reference is approved with it, `authority_hash`
 * commits it, and the code exchange, refresh, introspection and the
 * narrowing Token Exchange each carry it exactly; an exchange that
 * removes, replaces or adds a reference is refused.
 */

import type { Server } from "node:http";
import { authorityHash, type JsonValue, type ResourceContractRef } from "@mission/core";
import { contractsRequiring, DERIVATION_POLICY, RESOURCE_CONTRACTS } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { type AuthorityEntry, type BuiltAs, buildAuthorizationServer } from "../src/index.js";
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { delegationHandleParams } from "./delegation-handle.helper.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14251;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0]?.resource as string;
const FAR_EXP = LATER_EXPIRES_AT;
const VERIFIER = "resource-contract-verifier-0123456789-0123456789-0123";

const [DECLARED] = RESOURCE_CONTRACTS.declarations;
const CURRENT = DECLARED?.versions.find((v) => v.state === "current");
const SHIPPED: ResourceContractRef = {
  id: DECLARED?.id as string,
  version: CURRENT?.version as string,
  digest: CURRENT?.digest as string,
};
/** Well formed, never declared. */
const OTHER: ResourceContractRef = { ...SHIPPED, version: "1999-01-01" };

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Json = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
let clientKey: CryptoKey;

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

async function dpopProof(keys: Keys, extra: Json = {}): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

async function token(params: Record<string, string>, keys: Keys): Promise<{ status: number; body: Json }> {
  const send = async (extra: Json = {}) =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(keys, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Json };
}

/** A pushed request for this proposal, taken to its approval interaction, with its user agent's cookies. */
async function openInteraction(proposal: AuthorityEntry[]) {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Review third-quarter Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP },
      }),
      authorization_details: JSON.stringify(proposal),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const pushed = (await par.json()) as Json;
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(
    `${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: String(pushed.request_uri) })}`,
    { redirect: "manual" },
  );
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  /** Follow a decision's redirects to the client's redirect URI. */
  const follow = async (decided: Response): Promise<URL> => {
    keep(decided);
    let location = decided.headers.get("location") ?? "";
    while (location.startsWith(ISSUER)) {
      const r = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
      keep(r);
      location = r.headers.get("location") ?? "";
    }
    return new URL(location);
  };
  return { uid, cookie, follow };
}

async function approve(proposal: AuthorityEntry[]): Promise<URL> {
  const { uid, cookie, follow } = await openInteraction(proposal);
  const decideHeaders = { ...trustedApprovalHeaders(), "content-type": "application/json", cookie: cookie() };
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
  const res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  return follow(res);
}

async function issue(proposal: AuthorityEntry[]): Promise<{ at: string; rt: string; keys: Keys; missionId: string }> {
  const redirect = await approve(proposal);
  const code = redirect.searchParams.get("code");
  expect(code, redirect.toString()).toBeTruthy();
  const keys = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  const exchanged = await token(
    { grant_type: "authorization_code", code: code as string, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE },
    keys,
  );
  expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
  const at = exchanged.body.access_token as string;
  return { at, rt: exchanged.body.refresh_token as string, keys, missionId: (claims(at).mission as { id: string }).id };
}

const claims = (jwt: string): Json => JSON.parse(Buffer.from(jwt.split(".")[1] as string, "base64url").toString()) as Json;
const contractsOf = (details: unknown): unknown[] => (details as AuthorityEntry[]).map((e) => e.resource_contract);

async function introspect(tokenValue: string): Promise<Json> {
  const res = await fetch(`${ISSUER}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from("rs-payments:dev-introspection-rs-payments").toString("base64")}`,
    },
    body: new URLSearchParams({ token: tokenValue }).toString(),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as Json;
}

/** The async-delegation Token Exchange over the base token's delegation handle. */
async function exchange(base: string, keys: Keys, requested?: AuthorityEntry[]): Promise<{ status: number; body: Json }> {
  const handle = await token(delegationHandleParams(base, "ap-agent"), keys);
  expect(handle.status, JSON.stringify(handle.body)).toBe(200);
  return token(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      request_refresh_token: "true",
      subject_token: handle.body.access_token as string,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      creation_request_id: crypto.randomUUID(),
      ...(requested ? { authorization_details: JSON.stringify(requested) } : {}),
    },
    keys,
  );
}

/** The narrowing Token Exchange of the base access token (@spec mission-base#exchange, #2095). */
async function narrowing(base: string, keys: Keys, requested?: AuthorityEntry[]): Promise<{ status: number; body: Json }> {
  return token(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: base,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      ...(requested ? { authorization_details: JSON.stringify(requested) } : {}),
    },
    keys,
  );
}

const read = (r?: ResourceContractRef): AuthorityEntry[] => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read"],
    constraints: { vendors: ["acme"] },
    ...(r ? { resource_contract: r } : {}),
  } as AuthorityEntry,
];

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

describe("the resource contract reference survives every issuance path exactly (@spec resource-access#resource-contract, #249)", () => {
  let issued: { at: string; rt: string; keys: Keys; missionId: string };

  beforeAll(async () => {
    issued = await issue(read(SHIPPED));
  });

  it("the approval records the proposed current reference, authority_hash commits it, and the code-exchanged token carries it", () => {
    const record = as.kernel.get(issued.missionId);
    expect(record?.authority_set.map((e) => e.resource_contract)).toEqual([SHIPPED]);
    expect(record?.authority_hash).toBe(authorityHash(ISSUER, record?.authority_set as unknown as JsonValue[]));
    expect(contractsOf(claims(issued.at).authorization_details)).toEqual([SHIPPED]);
  });

  it("a refreshed access token and introspection carry it unchanged", async () => {
    const refreshed = await token({ grant_type: "refresh_token", refresh_token: issued.rt, resource: RESOURCE }, issued.keys);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(contractsOf(claims(refreshed.body.access_token as string).authorization_details)).toEqual([SHIPPED]);
    expect(contractsOf((await introspect(issued.at)).authorization_details)).toEqual([SHIPPED]);
  });

  it("an async-delegation Token Exchange carries it, whether it requests nothing narrower or restates it", async () => {
    const carried = await exchange(issued.at, issued.keys);
    expect(carried.status, JSON.stringify(carried.body)).toBe(200);
    expect(contractsOf(claims(carried.body.access_token as string).authorization_details)).toEqual([SHIPPED]);
    const restated = await exchange(issued.at, issued.keys, read(SHIPPED));
    expect(restated.status, JSON.stringify(restated.body)).toBe(200);
    expect(contractsOf(claims(restated.body.access_token as string).authorization_details)).toEqual([SHIPPED]);
  });

  it("a Token Exchange carries it, whether it requests nothing narrower or restates it", async () => {
    const carried = await narrowing(issued.at, issued.keys);
    expect(carried.status, JSON.stringify(carried.body)).toBe(200);
    expect(contractsOf(claims(carried.body.access_token as string).authorization_details)).toEqual([SHIPPED]);
    const restated = await narrowing(issued.at, issued.keys, read(SHIPPED));
    expect(restated.status, JSON.stringify(restated.body)).toBe(200);
    expect(contractsOf(claims(restated.body.access_token as string).authorization_details)).toEqual([SHIPPED]);
  });

  it("a Token Exchange that removes or replaces the reference is refused invalid_authorization_details: neither is narrowing", async () => {
    for (const requested of [read(), read(OTHER)]) {
      const res = await narrowing(issued.at, issued.keys, requested);
      expect(res.status, JSON.stringify(requested)).toBe(400);
      expect(res.body.error, JSON.stringify(requested)).toBe("invalid_authorization_details");
    }
  });

  it("a Token Exchange that adds a reference to an entry approved without one is refused: an unpinned approval never gains one", async () => {
    // Approved under the configuration before the cutover: the same declarations, requiring no reference.
    const unrequired = vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(contractsRequiring([]));
    let unpinned: Awaited<ReturnType<typeof issue>>;
    try {
      unpinned = await issue(read());
    } finally {
      unrequired.mockRestore();
    }
    expect(contractsOf(claims(unpinned.at).authorization_details)).toEqual([undefined]);
    const res = await narrowing(unpinned.at, unpinned.keys, read(SHIPPED));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_authorization_details");
  });
});

/**
 * @spec resource-access#resource-contract (#1847, D989): once configuration
 * requires a reference for any operation of the payments resource, a new
 * approval records the current reference in a read-only entry too, while a
 * Mission approved before that, without one, is preserved: its refresh and
 * its Token Exchange carry none, and its record is unchanged.
 */
describe("a reference-requiring resource pins new read-only approvals and leaves earlier ones unpinned through refresh and exchange (@spec resource-access#resource-contract, #1847, D989)", () => {
  const requiring = () => contractsRequiring(["payments:payment.execute"]);

  it("a new read-only approval records the current reference, the read itself not being required", async () => {
    const swap = vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(requiring());
    try {
      expect(requiring().requiresReference(RESOURCE, "payments:invoice.read")).toBe(false);
      const pinned = await issue(read());
      expect(contractsOf(as.kernel.get(pinned.missionId)?.authority_set)).toEqual([SHIPPED]);
      expect(contractsOf(claims(pinned.at).authorization_details)).toEqual([SHIPPED]);
    } finally {
      swap.mockRestore();
    }
  });

  it("a Mission approved without a reference before the requirement keeps none through a refresh and a Token Exchange after it", async () => {
    // Approved while configuration requires no reference for the resource,
    // whatever the shipped declarations require.
    const unrequired = vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(contractsRequiring([]));
    let earlier: Awaited<ReturnType<typeof issue>>;
    try {
      earlier = await issue(read());
    } finally {
      unrequired.mockRestore();
    }
    const before = as.kernel.get(earlier.missionId);
    expect(contractsOf(before?.authority_set)).toEqual([undefined]);
    const swap = vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(requiring());
    try {
      const refreshed = await token({ grant_type: "refresh_token", refresh_token: earlier.rt, resource: RESOURCE }, earlier.keys);
      expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
      expect(contractsOf(claims(refreshed.body.access_token as string).authorization_details)).toEqual([undefined]);
      const exchanged = await narrowing(earlier.at, earlier.keys);
      expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
      expect(contractsOf(claims(exchanged.body.access_token as string).authorization_details)).toEqual([undefined]);
      expect(as.kernel.get(earlier.missionId)?.authority_hash).toBe(before?.authority_hash);
      expect(contractsOf(as.kernel.get(earlier.missionId)?.authority_set)).toEqual([undefined]);
    } finally {
      swap.mockRestore();
    }
  });
});

describe("a proposed contract no longer current after the push is refused, never a 500 (@spec resource-access#resource-contract, mission#error-mapping, #1610)", () => {
  /** This AS's configuration, with no contract current for any entry any more. */
  const retired = () => {
    const configured = as.kernel.resourceContracts();
    return vi
      .spyOn(as.kernel, "resourceContracts")
      .mockReturnValue(Object.assign(Object.create(configured), { isCurrentFor: () => false }));
  };

  it("at the render: 400 invalid_authorization_details", async () => {
    const { uid, cookie } = await openInteraction(read(SHIPPED));
    const spy = retired();
    try {
      const page = await fetch(`${ISSUER}/interaction/${uid}`, { headers: { ...trustedApprovalHeaders(), cookie: cookie() } });
      expect(page.status).toBe(400);
      expect(((await page.json()) as Json).error).toBe("invalid_authorization_details");
    } finally {
      spy.mockRestore();
    }
  });

  it("at the decision: the request completes invalid_authorization_details and no Mission is created", async () => {
    const { uid, cookie, follow } = await openInteraction(read(SHIPPED));
    const decideHeaders = { ...trustedApprovalHeaders(), "content-type": "application/json", cookie: cookie() };
    const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
    const spy = retired();
    let decided: Response;
    try {
      decided = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
        method: "POST",
        redirect: "manual",
        headers: decideHeaders,
        body: JSON.stringify({ decision: "approve", render_revision }),
      });
    } finally {
      spy.mockRestore();
    }
    expect(decided.status).toBe(303);
    expect((await follow(decided)).searchParams.get("error")).toBe("invalid_authorization_details");
    expect(as.kernel.findByApprovalEvent(`apev_${uid}`)).toBeUndefined();
  });
});
