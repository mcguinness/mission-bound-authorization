/**
 * #2097 (D1341): a refresh whose `authorization_details` names an approved
 * entry unchanged is issued the grant's entry intact, in the token response
 * and the signed access token: every member as approved, an explicit
 * `resource_match: "exact"` and the issuer-held capability bindings included.
 * A request on the wire names no bindings, so the match sets the granted
 * entry's bindings aside; a request naming bindings matches only an entry
 * carrying exactly those. A strict subset keeps the narrowing path, under
 * the declared narrowing, and is refused where narrowing is undeclared.
 *
 * Two authorization servers over a copy of the shipped `config/` whose
 * payments read ceiling entry and reports ceiling entry each state
 * `resource_match: "exact"` explicitly, a member the projection's rebuild
 * drops: the shipped declaration, and `narrowing` undeclared for
 * `mission_resource_access`. The payments entry is catalog-sourced, so
 * approval records capability bindings on it.
 *
 * The file runs on a controlled clock (D1091).
 */
const { controlledClock, config } = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  const { cpSync, mkdtempSync, readFileSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const dir = mkdtempSync(join(tmpdir(), "mission-config-2097-"));
  cpSync(fileURLToPath(new URL("../../../config", import.meta.url)), dir, { recursive: true });
  const file = join(dir, "policy.json");
  const policy = JSON.parse(readFileSync(file, "utf8")) as { ceiling: Record<string, unknown>[] };
  (policy.ceiling[0] as Record<string, unknown>).resource_match = "exact";
  (policy.ceiling[3] as Record<string, unknown>).resource_match = "exact";
  writeFileSync(file, JSON.stringify(policy, null, 2));
  const previous = process.env.MISSION_CONFIG_DIR;
  process.env.MISSION_CONFIG_DIR = dir;
  return { controlledClock: installControlledClock(CONTROLLED_CLOCK_MS), config: { dir, previous } };
});

import { rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { NARROWING_UNDECLARED } from "@mission/core";
import { DERIVATION_POLICY, type TransformationCapabilities } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { type AuthorityEntry, type BuiltAs, buildAuthorizationServer } from "../src/index.js";
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { CONTROLLED_CLOCK_MS } from "./controlled-clock.helper.js";

const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "refresh-unchanged-entry-verifier-0123456789-0123456789";
/** The Intent's requested expiry, a week after the controlled instant. */
const EXPIRES_AT = new Date(CONTROLLED_CLOCK_MS + 7 * 86_400_000).toISOString().replace(".000Z", "Z");
/** The payments read ceiling entry, stating `resource_match: "exact"` in this file's configuration. */
const PAYMENTS_READ = DERIVATION_POLICY.ceiling[0] as AuthorityEntry;
/** The reports ceiling entry, stating `resource_match: "exact"` in this file's configuration. */
const REPORTS = DERIVATION_POLICY.ceiling[3] as AuthorityEntry;
const PAYMENTS = PAYMENTS_READ.resource as string;
const READ = "payments:invoice.read";

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Json = Record<string, unknown>;

/** Only `narrowing` undeclared: `delegation` and `projection` stay declared, so each witness isolates narrowing. */
const NARROWING_UNDECLARED_ONLY: TransformationCapabilities = {
  declared: { mission_resource_access: { delegation: true, projection: true } },
  narrowing: NARROWING_UNDECLARED,
  delegation: true,
  projection: true,
};

/** One authorization server under test. */
interface Srv {
  issuer: string;
  as: BuiltAs;
  server: Server;
  clientKey: CryptoKey;
}

async function start(extra: Record<string, unknown> = {}): Promise<Srv> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    ...extra,
  });
  server.on("request", as.provider.callback());
  return { issuer, as, server, clientKey: (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey };
}

function stop(s: Srv | undefined): Promise<void> {
  if (!s) return Promise.resolve();
  s.server.closeAllConnections();
  return new Promise<void>((r) => s.server.close(() => r()));
}

async function clientAssertion(s: Srv): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience(s.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(s.clientKey);
}

async function dpopProof(s: Srv, keys: Keys, extra: Json = {}): Promise<string> {
  return new SignJWT({ htu: `${s.issuer}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

async function token(s: Srv, params: Record<string, string>, keys: Keys): Promise<{ status: number; body: Json }> {
  const send = async (extra: Json = {}) =>
    fetch(`${s.issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(s, keys, extra) },
      body: new URLSearchParams({
        ...params,
        client_id: "ap-agent",
        client_assertion: await clientAssertion(s),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Json };
}

/** PAR proposing `proposal` for `resource`, and its headless approval: the authorization code. */
async function approvedCode(s: Srv, proposal: AuthorityEntry[], resource: string): Promise<string> {
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER)),
  ).toString("base64url");
  const par = await fetch(`${s.issuer}/request`, {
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
        intent: { goal: "Review Acme invoices and reports", target_resources: [resource], expires_at: EXPIRES_AT },
      }),
      authorization_details: JSON.stringify(proposal),
      client_assertion: await clientAssertion(s),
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
    `${s.issuer}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: String(pushed.request_uri) })}`,
    { redirect: "manual" },
  );
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const decideHeaders = { ...trustedApprovalHeaders(), "content-type": "application/json", cookie: cookie() };
  const render_revision = await renderedRevision(s.issuer, uid, decideHeaders);
  res = await fetch(`${s.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(s.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code");
  expect(code, location).toBeTruthy();
  return code as string;
}

/** Approval of `proposal` and the code exchange for `resource`: the tokens and the approved Authority Set. */
async function issue(
  s: Srv,
  proposal: AuthorityEntry[],
  resource: string,
): Promise<{ refreshToken: string; keys: Keys; approved: AuthorityEntry[] }> {
  const code = await approvedCode(s, proposal, resource);
  const keys = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  const exchanged = await token(
    s,
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource },
    keys,
  );
  expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
  const missionId = (decodeJwt(exchanged.body.access_token as string) as { mission: { id: string } }).mission.id;
  const record = s.as.kernel.get(missionId);
  expect(record?.state).toBe("active");
  return {
    refreshToken: exchanged.body.refresh_token as string,
    keys,
    approved: structuredClone(record?.authority_set ?? []) as AuthorityEntry[],
  };
}

const refresh = (s: Srv, refreshToken: string, keys: Keys, resource: string, details?: unknown[]) =>
  token(
    s,
    {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      resource,
      ...(details === undefined ? {} : { authorization_details: JSON.stringify(details) }),
    },
    keys,
  );

/** The entry as a client names it on the wire: the issuer-held capability bindings left out. */
const onTheWire = ({ capability_sources: _bindings, ...entry }: AuthorityEntry): AuthorityEntry => entry as AuthorityEntry;

/** A 200 whose token response and signed access token both carry exactly `expected`. */
function expectIssuedExactly(res: { status: number; body: Json }, expected: readonly AuthorityEntry[]): void {
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  expect(res.body.authorization_details).toEqual(expected);
  expect(decodeJwt(res.body.access_token as string).authorization_details).toEqual(expected);
}

/** Every refresh of `s`'s approval grants rotates (the elapsed share read as 80%), so a refusal after consumption would spend the token. */
function rotating(s: Srv): void {
  vi.spyOn(s.as.provider.RefreshToken.prototype as unknown as { ttlPercentagePassed(): number }, "ttlPercentagePassed").mockReturnValue(80);
}

/** Run `fn`, counting the refresh tokens `s` saves meanwhile. */
async function countingRefreshSaves<T>(s: Srv, fn: () => Promise<T>): Promise<{ result: T; saved: number }> {
  let saved = 0;
  const onSaved = () => {
    saved += 1;
  };
  s.as.provider.on("refresh_token.saved", onSaved);
  try {
    return { result: await fn(), saved };
  } finally {
    s.as.provider.removeListener("refresh_token.saved", onSaved);
  }
}

let shipped: Srv | undefined;
let undeclared: Srv | undefined;

beforeAll(async () => {
  shipped = await start();
  undeclared = await start({ transformationCapabilities: NARROWING_UNDECLARED_ONLY });
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  await Promise.all([stop(shipped), stop(undeclared)]);
  controlledClock.restore();
  if (config.previous === undefined) delete process.env.MISSION_CONFIG_DIR;
  else process.env.MISSION_CONFIG_DIR = config.previous;
  rmSync(config.dir, { recursive: true, force: true });
});

describe("a refresh naming an approved entry unchanged is issued the grant's entry intact (#2097, D1341; @spec mission#refresh-tokens, mission#subset, mission#transformation-capabilities)", () => {
  it("with narrowing undeclared, a refresh naming the approved entry unchanged is issued it exactly as approved, resource_match exact kept, in the response and the signed token", async () => {
    const s = undeclared as Srv;
    const issued = await issue(s, [structuredClone(REPORTS)], REPORTS.resource as string);
    const [approved] = issued.approved;
    expect(issued.approved).toHaveLength(1);
    expect(approved).toHaveProperty("resource_match", "exact");
    expect(approved).not.toHaveProperty("capability_sources");
    const res = await refresh(s, issued.refreshToken, issued.keys, REPORTS.resource as string, [approved]);
    expectIssuedExactly(res, issued.approved);
  });

  it("with narrowing undeclared, a refresh naming an approved entry that carries capability bindings unchanged is issued it intact, the bindings included, whether the request leaves the bindings out or names them", async () => {
    const s = undeclared as Srv;
    const issued = await issue(s, [structuredClone(PAYMENTS_READ)], PAYMENTS);
    const [approved] = issued.approved as [AuthorityEntry];
    expect(issued.approved).toHaveLength(1);
    expect(approved).toHaveProperty("resource_match", "exact");
    expect(approved.capability_sources?.length).toBeGreaterThan(0);
    expect(approved).toHaveProperty("resource_contract");
    // As on the wire: the request names no binding.
    expectIssuedExactly(await refresh(s, issued.refreshToken, issued.keys, PAYMENTS, [onTheWire(approved)]), issued.approved);
    // Echoing the issued entry, bindings and all.
    expectIssuedExactly(await refresh(s, issued.refreshToken, issued.keys, PAYMENTS, [approved]), issued.approved);
  });

  it("a refresh naming the approved entry with a capability binding the grant does not record is refused invalid_authorization_details before consumption, never issued the grant's bindings in its place", async () => {
    const s = undeclared as Srv;
    const issued = await issue(s, [structuredClone(PAYMENTS_READ)], PAYMENTS);
    const [approved] = issued.approved as [AuthorityEntry];
    const [binding] = approved.capability_sources ?? [];
    expect(binding).toBeDefined();
    const altered = { ...approved, capability_sources: [{ ...binding, tool_id: `${binding?.tool_id}-substituted` }] } as AuthorityEntry;
    rotating(s);
    const refused = await countingRefreshSaves(s, () => refresh(s, issued.refreshToken, issued.keys, PAYMENTS, [altered]));
    expect(refused.result.status, JSON.stringify(refused.result.body)).toBe(400);
    expect(refused.result.body.error).toBe("invalid_authorization_details");
    expect(refused.result.body).not.toHaveProperty("access_token");
    expect(refused.saved).toBe(0);
    expectIssuedExactly(await refresh(s, issued.refreshToken, issued.keys, PAYMENTS, [onTheWire(approved)]), issued.approved);
  });

  it("with narrowing undeclared, a refresh naming the approved entry narrowed is refused invalid_authorization_details before consumption, saving no refresh token, and the same token then refreshes the entry intact", async () => {
    const s = undeclared as Srv;
    const issued = await issue(s, [structuredClone(PAYMENTS_READ)], PAYMENTS);
    const [approved] = issued.approved as [AuthorityEntry];
    rotating(s);
    const narrowed = { ...onTheWire(approved), actions: [READ] };
    const refused = await countingRefreshSaves(s, () => refresh(s, issued.refreshToken, issued.keys, PAYMENTS, [narrowed]));
    expect(refused.result.status, JSON.stringify(refused.result.body)).toBe(400);
    expect(refused.result.body.error).toBe("invalid_authorization_details");
    expect(refused.result.body).not.toHaveProperty("access_token");
    expect(refused.saved).toBe(0);
    expectIssuedExactly(await refresh(s, issued.refreshToken, issued.keys, PAYMENTS), issued.approved);
  });

  it("under the shipped declaration, a refresh naming a strict subset of the approved entry is issued the narrowed entry with only the retained action's bindings, and one naming the entry unchanged is issued what a refresh naming nothing is", async () => {
    const s = shipped as Srv;
    const issued = await issue(s, [structuredClone(PAYMENTS_READ)], PAYMENTS);
    const [approved] = issued.approved as [AuthorityEntry];
    expect(approved.capability_sources?.some((b) => b.action === READ)).toBe(true);
    const narrowed = await refresh(s, issued.refreshToken, issued.keys, PAYMENTS, [{ ...onTheWire(approved), actions: [READ] }]);
    expect(narrowed.status, JSON.stringify(narrowed.body)).toBe(200);
    const [entry] = decodeJwt(narrowed.body.access_token as string).authorization_details as [AuthorityEntry];
    expect(narrowed.body.authorization_details).toEqual([entry]);
    expect(entry.actions).toEqual([READ]);
    expect(entry.constraints).toEqual(approved.constraints);
    expect(entry.resource_contract).toEqual(approved.resource_contract);
    expect(entry.capability_sources).toEqual(approved.capability_sources?.filter((b) => b.action === READ));
    const whole = await refresh(s, issued.refreshToken, issued.keys, PAYMENTS);
    expect(whole.status, JSON.stringify(whole.body)).toBe(200);
    const unchanged = await refresh(s, issued.refreshToken, issued.keys, PAYMENTS, [onTheWire(approved)]);
    expectIssuedExactly(unchanged, whole.body.authorization_details as AuthorityEntry[]);
  });
});
