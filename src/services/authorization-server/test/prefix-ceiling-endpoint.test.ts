/**
 * @spec resource-access#subset, resource-access#resource-matching,
 * mission#derivation-modes, mission#approval-authentication (#1440)
 *
 * A configured `prefix` ceiling through the real authorization server, booted
 * over a copy of the shipped `config/` whose payments read ceiling entry is
 * `prefix`, beside the shipped containment rules (containment pairs by
 * resource-set overlap, #1463): the typed loader admits it, the approval
 * decision derives a narrower `exact` or `prefix` proposal under it and
 * classifies the derived entry through the shared matcher, and the issued
 * token carries the derived entry. The payments write ceiling stays `exact`,
 * so a `prefix` request against an `exact` grant naming the same resource is
 * refused. A containment selector through the advertised Mission Lifecycle
 * endpoint reaches an entry approved beneath the `prefix` ceiling.
 */

const hoisted = await vi.hoisted(async () => {
  const { cpSync, mkdtempSync, readFileSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const dir = mkdtempSync(join(tmpdir(), "mission-config-1440-"));
  cpSync(fileURLToPath(new URL("../../../config", import.meta.url)), dir, { recursive: true });
  const file = join(dir, "policy.json");
  const policy = JSON.parse(readFileSync(file, "utf8")) as { ceiling: Record<string, unknown>[] };
  (policy.ceiling[0] as Record<string, unknown>).resource_match = "prefix";
  // #1377 (D1037): the plain resource server's ceiling is a prefix too, so a
  // prefix entry beneath it can be projected to its scope-only mapping.
  const topology = JSON.parse(readFileSync(join(dir, "topology.json"), "utf8")) as { resources: { plainRs: string } };
  const plainCeiling = policy.ceiling.find((e) => e.resource === topology.resources.plainRs);
  if (!plainCeiling) throw new Error("policy.json names no plain resource server ceiling");
  plainCeiling.resource_match = "prefix";
  writeFileSync(file, JSON.stringify(policy, null, 2));
  // The shipped containment rules stay configured: since #1463 containment
  // pairs by resource-set overlap, so a prefix ceiling loads beside them.
  const previous = process.env.MISSION_CONFIG_DIR;
  process.env.MISSION_CONFIG_DIR = dir;
  return { dir, previous };
});

import { rmSync } from "node:fs";
import type { Server } from "node:http";
import {
  CONTAINMENT_POLICY,
  DERIVATION_POLICY,
  pinnedToCurrentContract,
  SCOPE_PROJECTION,
  TOPOLOGY,
} from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { type AuthorityEntry, type BuiltAs, buildAuthorizationServer, MISSION_LIFECYCLE_SCOPE } from "../src/index.js";
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { type LifecycleTestClient, lifecycleAt, newLifecycleClient } from "./lifecycle-endpoint.helper.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14940;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0]?.resource as string;
const INVOICES = `${RESOURCE}/invoices`;
const INV1 = `${INVOICES}/inv-1`;
const SIBLING = `${RESOURCE}-archive/invoices`;
const PLAIN = TOPOLOGY.resources.plainRs;
const REPORTS = `${PLAIN}/reports`;
const REPORT_READ = "reports:report.read";
/** The live mapping the AS reads at every issuance. */
const MAPPING = structuredClone(SCOPE_PROJECTION);
const FAR_EXP = LATER_EXPIRES_AT;
const VERIFIER = "prefix-ceiling-verifier-0123456789-0123456789-0123456";

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Json = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
let clientKey: CryptoKey;
/** The registered Lifecycle client that sends `contain` at the advertised endpoint (D1475). */
let soc: LifecycleTestClient;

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

async function push(
  proposal: AuthorityEntry[],
  targets: string[],
  resource = RESOURCE,
): Promise<{ status: number; body: Json }> {
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER)),
  ).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Review third-quarter Acme invoices", target_resources: targets, expires_at: FAR_EXP },
      }),
      authorization_details: JSON.stringify(proposal),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  return { status: par.status, body: (await par.json()) as Json };
}

/** PAR and the approval decision: the final redirect (a code, or the refusal). */
async function approve(proposal: AuthorityEntry[], targets: string[], resource = RESOURCE): Promise<URL> {
  const pushed = await push(proposal, targets, resource);
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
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
    `${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: String(pushed.body.request_uri) })}`,
    { redirect: "manual" },
  );
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const decideHeaders = { ...trustedApprovalHeaders(), "content-type": "application/json", cookie: cookie() };
  // The decision names the page rendered to the Approver (#1446). A proposal
  // that derives nothing renders no page, and the decision refuses it at
  // derivation, before any rendering is consulted.
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders).catch(() => undefined);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  return new URL(location);
}

/** The code exchange for an approval's redirect, under a fresh DPoP key. */
async function redeem(redirect: URL, resource: string): Promise<{ status: number; body: Json; keys: Keys }> {
  const code = redirect.searchParams.get("code");
  expect(code, redirect.toString()).toBeTruthy();
  const keys = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  const exchanged = await token(
    { grant_type: "authorization_code", code: code as string, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource },
    keys,
  );
  return { ...exchanged, keys };
}

const claims = (jwt: string): Json =>
  JSON.parse(Buffer.from(jwt.split(".")[1] as string, "base64url").toString()) as Json;

/** The full issuance: approval, then the code exchange. */
async function issue(
  proposal: AuthorityEntry[],
  targets: string[],
  resource = RESOURCE,
): Promise<{ at: string; rt: string; keys: Keys; missionId: string }> {
  const exchanged = await redeem(await approve(proposal, targets, resource), resource);
  expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
  const at = exchanged.body.access_token as string;
  return {
    at,
    rt: exchanged.body.refresh_token as string,
    keys: exchanged.keys,
    missionId: (claims(at).mission as { id: string }).id,
  };
}

const read = (resource: string, resource_match?: "prefix"): AuthorityEntry =>
  ({
    type: "mission_resource_access",
    resource,
    ...(resource_match ? { resource_match } : {}),
    actions: ["payments:invoice.read"],
    constraints: { vendors: ["acme"] },
  }) as AuthorityEntry;

const schedule = (resource_match?: "prefix"): AuthorityEntry =>
  ({
    type: "mission_resource_access",
    resource: RESOURCE,
    ...(resource_match ? { resource_match } : {}),
    actions: ["payments:payment.schedule"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  }) as AuthorityEntry;

/** The narrowing Token Exchange of the base access token (@spec mission-base#exchange, #2095). */
async function exchange(base: string, keys: Keys, requested: AuthorityEntry[]): Promise<{ status: number; body: Json }> {
  return token(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: base,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      authorization_details: JSON.stringify(requested),
    },
    keys,
  );
}

/** The derived entries' resource members, as the Mission records them. */
const resourcesOf = (entries: readonly AuthorityEntry[] | undefined) =>
  (entries ?? []).map((e) => ({ resource: e.resource, ...(e.resource_match ? { resource_match: e.resource_match } : {}) }));

beforeAll(async () => {
  soc = await newLifecycleClient("svc:soc");
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    scopeProjection: MAPPING,
    testClients: [soc.metadata],
    lifecycleClientGrants: { "svc:soc": [MISSION_LIFECYCLE_SCOPE] },
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  if (hoisted.previous === undefined) delete process.env.MISSION_CONFIG_DIR;
  else process.env.MISSION_CONFIG_DIR = hoisted.previous;
  rmSync(hoisted.dir, { recursive: true, force: true });
});

describe("a configured prefix ceiling derives through the authorization server (@spec resource-access#subset, #1440)", () => {
  it("the typed loader keeps the configured ceiling entry's prefix", () => {
    expect(DERIVATION_POLICY.ceiling[0]?.resource_match).toBe("prefix");
    expect(DERIVATION_POLICY.ceiling[1]?.resource_match).toBeUndefined();
  });

  it("an exact proposal beneath the prefix ceiling derives as the proposal's own exact resource, is classified by the approval floor, and the issued token carries it", async () => {
    const issued = await issue([read(INV1)], [RESOURCE, INV1]);
    const record = as.kernel.get(issued.missionId);
    expect(resourcesOf(record?.authority_set)).toEqual([{ resource: INV1 }]);
    expect(resourcesOf(claims(issued.at).authorization_details as AuthorityEntry[])).toEqual([{ resource: INV1 }]);
  });

  it("a prefix proposal within the prefix ceiling derives as a prefix entry keeping its own base", async () => {
    const issued = await issue([read(INVOICES, "prefix")], [RESOURCE, INVOICES]);
    const record = as.kernel.get(issued.missionId);
    expect(resourcesOf(record?.authority_set)).toEqual([{ resource: INVOICES, resource_match: "prefix" }]);
    expect(resourcesOf(claims(issued.at).authorization_details as AuthorityEntry[])).toEqual([
      { resource: INVOICES, resource_match: "prefix" },
    ]);
  });

  it("a Token Exchange from a prefix entry issues a narrower prefix or an exact resource beneath it, and refuses a broader prefix or a sibling", async () => {
    const issued = await issue([read(INVOICES, "prefix")], [RESOURCE, INVOICES]);
    // Each request carries the reference the grant carries where one applies:
    // the payments resource requires one, so a fresh approval records it
    // (#249 C.3b, D989), and a refusal below is for the resource alone.
    for (const requested of [read(`${INVOICES}/2026`, "prefix"), read(INV1)].map((e) => pinnedToCurrentContract(e))) {
      const ok = await exchange(issued.at, issued.keys, [requested]);
      expect(ok.status, JSON.stringify(ok.body)).toBe(200);
      expect(resourcesOf(claims(ok.body.access_token as string).authorization_details as AuthorityEntry[])).toEqual(
        resourcesOf([requested]),
      );
    }
    for (const requested of [read(RESOURCE, "prefix"), read(SIBLING)].map((e) => pinnedToCurrentContract(e))) {
      const res = await exchange(issued.at, issued.keys, [requested]);
      expect(res.status, JSON.stringify(requested)).toBe(400);
      expect(res.body.error, JSON.stringify(requested)).toBe("invalid_authorization_details");
    }
  });

  it("a proposal for a sibling outside the prefix boundary derives nothing and is refused at the approval decision, creating no Mission", async () => {
    const before = as.kernel.allMissions().length;
    const redirect = await approve([read(SIBLING)], [RESOURCE, SIBLING]);
    expect(redirect.searchParams.get("error")).toBe("invalid_authorization_details");
    expect(as.kernel.allMissions().length).toBe(before);
  });
});

describe("a finer entry pairs with the resource that serves it through the shared matcher (@spec mission#introspection, status#mission-status-response, capability-binding#capability-source-binding, #1440)", () => {
  let issued: { at: string; rt: string; keys: Keys; missionId: string };
  beforeAll(async () => {
    issued = await issue([read(INV1)], [RESOURCE, INV1]);
  });

  it("introspection by the payments resource server discloses the finer entry its resource serves", async () => {
    const res = await fetch(`${ISSUER}/introspect`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${Buffer.from("rs-payments:dev-introspection-rs-payments").toString("base64")}`,
      },
      body: new URLSearchParams({ token: issued.at }).toString(),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as Json;
    expect(body.active).toBe(true);
    expect(resourcesOf(body.authorization_details as AuthorityEntry[])).toEqual([{ resource: INV1 }]);
  });

  it("the audience-scoped Mission Status response lists the finer entry for the payments audience and nothing for another audience", async () => {
    // The signed response the kernel builds for an audience-scoped read.
    const scoped = async (audience: string) => {
      const jws = await as.kernel.signedStatus(issued.missionId, { audience, requester: "rs-payments", caller: "rs-payments" });
      return claims(jws).authorization_details as AuthorityEntry[];
    };
    expect(resourcesOf(await scoped(RESOURCE))).toEqual([{ resource: INV1 }]);
    expect(await scoped(DERIVATION_POLICY.ceiling[2]?.resource as string)).toEqual([]);
  });

  it("the trusted catalog resolves the finer entry's catalog-sourced action, as for the payments service's own entry", () => {
    const sources = as.kernel.get(issued.missionId)?.authority_set[0]?.capability_sources ?? [];
    expect(sources.map((b) => b.action)).toEqual(["payments:invoice.read"]);
    expect(sources[0]?.tool_id).toMatch(/^mcp:\/\/payments\.demo\/tools\//);
  });
});

describe("a prefix request is never within an exact grant naming the same resource (@spec resource-access#subset, #1440)", () => {
  it("a prefix proposal over the exact write ceiling narrows to the exact entry, and a refresh asking for the prefix entry is refused invalid_authorization_details while the exact one is issued", async () => {
    const issued = await issue([schedule("prefix")], [RESOURCE]);
    const record = as.kernel.get(issued.missionId);
    expect(resourcesOf(record?.authority_set)).toEqual([{ resource: RESOURCE }]);
    const refused = await token(
      {
        grant_type: "refresh_token",
        refresh_token: issued.rt,
        resource: RESOURCE,
        authorization_details: JSON.stringify([schedule("prefix")]),
      },
      issued.keys,
    );
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_authorization_details");
    // Control: the exact entry naming the same resource is within the grant,
    // restated with any contract reference the grant carries (#249, D865).
    const granted = record?.authority_set[0]?.resource_contract;
    const exact = await token(
      {
        grant_type: "refresh_token",
        refresh_token: issued.rt,
        resource: RESOURCE,
        authorization_details: JSON.stringify([{ ...schedule(), ...(granted ? { resource_contract: granted } : {}) }]),
      },
      issued.keys,
    );
    expect(exact.status, JSON.stringify(exact.body)).toBe(200);
    expect(resourcesOf(claims(exact.body.access_token as string).authorization_details as AuthorityEntry[])).toEqual([
      { resource: RESOURCE },
    ]);
  });
});

describe("containment beside a configured prefix ceiling, through the advertised Mission Lifecycle endpoint (@spec containment#selector-matching, #1463, D1475)", () => {
  const LIST = "payments:invoice.list";
  const READ = "payments:invoice.read";
  const both = (resource: string): AuthorityEntry =>
    ({
      type: "mission_resource_access",
      resource,
      actions: [LIST, READ],
      constraints: { vendors: ["acme"] },
    }) as AuthorityEntry;

  /** `contain` from the registered Lifecycle client, form-encoded, `event` and `remove` JSON-encoded. */
  const contain = (missionId: string, event_id: string, remove: unknown[]) =>
    lifecycleAt(ISSUER, soc, missionId, {
      nonce: crypto.randomUUID(),
      operation: "contain",
      event: { type: "anomaly.detected", source: "svc:soc", observed_at: new Date().toISOString(), event_id },
      remove,
    });

  const refreshedActions = async (issued: { rt: string; keys: Keys }) => {
    const res = await token({ grant_type: "refresh_token", refresh_token: issued.rt, resource: RESOURCE }, issued.keys);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    issued.rt = (res.body.refresh_token as string | undefined) ?? issued.rt;
    return (claims(res.body.access_token as string).authorization_details as AuthorityEntry[]).map((e) => ({
      resource: e.resource,
      actions: e.actions,
    }));
  };

  it("the authorization server boots with the shipped containment rules beside the prefix ceiling", () => {
    expect(CONTAINMENT_POLICY.rules.length).toBeGreaterThan(0);
    expect(DERIVATION_POLICY.ceiling[0]?.resource_match).toBe("prefix");
  });

  it("an exact service-root selector leaves an entry approved beneath the prefix ceiling untouched, and a declared prefix selector contains it", async () => {
    const issued = await issue([both(INV1)], [RESOURCE, INV1]);
    expect((await contain(issued.missionId, "evt-1463-exact", [{ resource: RESOURCE, actions: [LIST] }])).status).toBe(200);
    expect(await refreshedActions(issued)).toEqual([{ resource: INV1, actions: [LIST, READ] }]);

    const res = await contain(issued.missionId, "evt-1463-prefix", [{ resource: RESOURCE, resource_match: "prefix", actions: [LIST] }]);
    expect(res.status).toBe(200);
    expect(((await res.json()) as Json).containment_version).toBe(2);
    expect(await refreshedActions(issued)).toEqual([{ resource: INV1, actions: [READ] }]);
  });

  it("refuses a selector the matcher cannot decide with invalid_request, committing nothing", async () => {
    const issued = await issue([both(INV1)], [RESOURCE, INV1]);
    const before = as.kernel.get(issued.missionId)?.version;
    const res = await contain(issued.missionId, "evt-1463-glob", [{ resource: RESOURCE, resource_match: "glob", actions: [LIST] }]);
    expect(res.status).toBe(400);
    expect(((await res.json()) as Json).error).toBe("invalid_request");
    expect(as.kernel.get(issued.missionId)?.version).toBe(before);
    expect(as.kernel.get(issued.missionId)?.containment).toBeUndefined();
  });
});

/**
 * @spec resource-access#scope-projection, condition 1 (#1377, D1037): "A
 * `prefix` entry projects safely only when the mapping scopes the value to
 * that same prefix, or to a narrower resource within it"; a value over a
 * broader ancestor is never a safe projection of it. The plain resource
 * server's ceiling is a prefix here, and its mapping is `scope`-only.
 */
describe("a prefix entry projects to scope only within its own prefix (@spec resource-access#scope-projection, #1377)", () => {
  const value = (resource: string, match: "exact" | "prefix") => ({
    rights: { type: "mission_resource_access", resource, match, actions: [REPORT_READ] },
    mandatory_controls: {},
  });
  async function withPlain(scopes: Record<string, unknown>, run: () => Promise<void>): Promise<void> {
    const audiences = MAPPING.audiences as Record<string, unknown>;
    const saved = audiences[PLAIN];
    audiences[PLAIN] = { version: `prefix-${Object.keys(scopes).join("+")}`, mission_aware: false, mode: "scope_only", scopes };
    try {
      await run();
    } finally {
      audiences[PLAIN] = saved;
    }
  }
  const reports = {
    type: "mission_resource_access",
    resource: REPORTS,
    resource_match: "prefix",
    actions: [REPORT_READ],
  } as AuthorityEntry;

  it("emits the values scoped to the entry's prefix or to a narrower resource within it, and not the ancestor's value", async () => {
    await withPlain(
      {
        "reports.read": value(REPORTS, "prefix"),
        "reports.q3.read": value(`${REPORTS}/q3`, "exact"),
        "all.read": value(PLAIN, "prefix"),
      },
      async () => {
        const issued = await issue([reports], [PLAIN, REPORTS], PLAIN);
        expect(resourcesOf(as.kernel.get(issued.missionId)?.authority_set)).toEqual([
          { resource: REPORTS, resource_match: "prefix" },
        ]);
        expect(claims(issued.at).scope).toBe("reports.q3.read reports.read");
      },
    );
  });

  it("refuses invalid_target where the only mapped value is scoped to an ancestor of the entry's prefix", async () => {
    await withPlain({ "all.read": value(PLAIN, "prefix") }, async () => {
      const res = await redeem(await approve([reports], [PLAIN, REPORTS], PLAIN), PLAIN);
      expect(res.status, JSON.stringify(res.body)).toBe(400);
      expect(res.body.error).toBe("invalid_target");
      expect(res.body.error_description).toMatch(/no safe scope projection/);
    });
  });
});
