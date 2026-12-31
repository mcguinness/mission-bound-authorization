/**
 * @spec mission#approval-authentication (Stage 3 W1a, D1435): an
 * `authorization_details` entry whose `actions` is absent or empty names
 * authority no classification has classified, so every approval surface
 * treats it as potentially write-bearing until classified: its approval needs
 * an Approver distinct from the Subject who holds the approver role, as an
 * entry naming a write action does. An absent and an empty `actions` are
 * read alike; neither qualifies for a less restrictive approval path.
 *
 * Every witness here approves with the Approver who IS the Subject, so the
 * distinct-Approver rule answers rather than the approval-authentication
 * floor, which refuses both entries as unclassified for any Approver. The
 * surfaces: the Mission approval page and its decision route, the Expansion
 * deferral's review (its page and its decision), and the direct approval
 * rule a recorded direct approval replays. Each has a control: the same
 * self-approval of classified authority naming no write action is not
 * refused.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, CANONICAL_RESOURCE, DERIVATION_POLICY } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import {
  ApprovalSessionStore,
  type AuthorityEntry,
  buildAuthorizationServer,
  type BuiltAs,
  directApprovalRuleFrom,
  evaluateDirectApprovalRule,
  parseDirectApprovalRule,
} from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { PAY, paymentType } from "./payment-type.helper.js";
import { decide, type Json, type PayHarness, payAssembly, payServers, RS_B } from "./registered-type-as.helper.js";

/** A deployment-defined type whose definition admits any entry, one naming no action included. */
const VOUCHER = "https://x.example/types/voucher";
const voucher = { metadata: { description: "A voucher (D1435 test type) whose definition admits any entry" }, validate: () => undefined };
/** The same, keyed by `resource`, for the Expansion witnesses at the payments resource. */
const KEYED = "https://x.example/types/keyed-voucher";
const keyed = { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true };

/** The approval page's answer to a principal who may not learn why the request cannot be approved. */
const WITHHELD = "this request cannot be approved; its details are shown only to an Approver who may approve it";
const UNCLASSIFIED_AT_RS_B = `the approval-authentication floor's classification names no action of the entry at locations ["${RS_B}"]; unclassified authority is refused`;

/** Bob approving for himself: a known Subject who holds the approver role and needs no approve-for authority over himself. */
const SELF = { sub: "bob", subject: null } as const;

/** The servers this file opened beside the payment harness's. */
const servers: Server[] = [];

afterAll(async () => {
  for (const s of [...payServers, ...servers]) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

describe("an entry with absent or empty actions is write-bearing at the Mission approval page and decision route (@spec mission#approval-authentication, Stage 3 W1a, D1435)", () => {
  const EMPTY: Json = { type: VOUCHER, locations: [RS_B], actions: [] };
  const ABSENT: Json = { type: VOUCHER, locations: [RS_B] };
  /** Classified `consequential_write` by the floor: write-bearing, so not self-approvable (D1498). */
  const CLASSIFIED: Json = { type: VOUCHER, locations: [RS_B], actions: ["pay"] };
  /** Classified `consequential_read` by the floor: read-only, so self-approvable. */
  const CLASSIFIED_READ: Json = { type: VOUCHER, locations: [RS_B], actions: ["view"] };
  let h: PayHarness;

  beforeAll(async () => {
    h = await payAssembly({
      types: { [PAY]: paymentType(), [VOUCHER]: voucher } as never,
      ceiling: [EMPTY, ABSENT, CLASSIFIED, CLASSIFIED_READ],
      classification: [{ type: VOUCHER, resource: RS_B, cross_domain: false, actions: { pay: "consequential_write", view: "consequential_read" } }],
    });
  });

  it("withholds the cause on the approval page from an Approver who is the Subject, as from one who may not approve write-bearing authority, and creates no Mission", async () => {
    for (const [label, entry] of [
      ["absent actions", ABSENT],
      ["empty actions", EMPTY],
    ] as const) {
      const page = await decide(h, [entry], RS_B, undefined, { approver: SELF });
      expect(page.status, `${label}: ${page.body}`).toBe(400);
      // The floor refuses first for every Approver; only one who may approve the request learns its cause.
      expect(JSON.parse(page.body), label).toEqual({ error: "access_denied", error_description: WITHHELD });
      expect(page.body, label).not.toContain("unclassified authority is refused");
      expect(page.created, label).toBe(0);
    }
  });

  it("refuses at the decision route an Approver who is the Subject with the distinct-Approver refusal, not the floor's, completing the request access_denied and creating no Mission", async () => {
    for (const [label, entry] of [
      ["absent actions", ABSENT],
      ["empty actions", EMPTY],
    ] as const) {
      const decided = await decide(h, [entry], RS_B, undefined, { render: false, approver: SELF });
      expect(decided.status, `${label}: ${decided.body}`).toBe(303);
      const answer = new URL(decided.location).searchParams;
      expect([answer.get("error"), answer.get("error_description"), answer.get("code")], label).toEqual([
        "access_denied",
        "write-bearing missions require a distinct approver",
        null,
      ]);
      expect(decided.created, label).toBe(0);
    }
  });

  it("control: a distinct Approver is refused only by the floor, and the Subject approving authority the floor classifies a read for itself creates the Mission, while authority it classifies a write it may not (D1498)", async () => {
    const distinct = await decide(h, [EMPTY], RS_B);
    expect(JSON.parse(distinct.body)).toEqual({ error: "access_denied", error_description: UNCLASSIFIED_AT_RS_B });
    const approved = await decide(h, [CLASSIFIED_READ], RS_B, undefined, { approver: SELF });
    expect(approved.status, approved.body).toBe(303);
    expect(new URL(approved.location).searchParams.get("code")).toBeTruthy();
    expect(approved.created).toBe(1);
    // Classified a write, though no write list ever named `pay`: the page refuses its Subject (D37, D1498).
    const written = await decide(h, [CLASSIFIED], RS_B, undefined, { approver: SELF });
    expect([written.status, written.created], written.body).toEqual([403, 0]);
    expect(written.body).toContain('data-error="approval_forbidden"');
  });
});

describe("an Expansion successor entry with absent or empty actions is write-bearing at the deferral review (@spec mission#approval-authentication, expansion#completion-modes, Stage 3 W1a, D1435)", () => {
  const RESOURCE = CANONICAL_RESOURCE;
  const CLIENT = "write-bearing-agent";
  const REDIRECT_URI = "http://localhost:9999/cb";
  const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
  const read = (actions: string[]): Json => ({ type: "mission_resource_access", resource: RESOURCE, actions, constraints: { vendors: ["acme"] } });
  /** The zero-action entries at a resource with no resource contract. */
  const HR = "http://localhost:4499/mcp";
  const EMPTY: Json = { type: KEYED, resource: HR, actions: [] };
  const ABSENT: Json = { type: KEYED, resource: HR };
  /**
   * The same at the payments resource, whose declarations require a
   * reference (D1494): the type is another specification's, so no contract
   * applies to its entries.
   */
  const CONTRACTED_EMPTY: Json = { type: KEYED, resource: RESOURCE, actions: [] };
  const CONTRACTED_ABSENT: Json = { type: KEYED, resource: RESOURCE };
  const sessions = new ApprovalSessionStore();
  let as: BuiltAs;
  let issuer: string;
  let clientKey: CryptoKey;
  let dpop: CryptoKeyPair;

  beforeAll(async () => {
    const server = createServer();
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    servers.push(server);
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const keys = await generateKeyPair("ES256", { extractable: true });
    clientKey = keys.privateKey;
    dpop = await generateKeyPair("ES256", { extractable: true });
    const ceiling = [...DERIVATION_POLICY.ceiling, EMPTY, ABSENT, CONTRACTED_EMPTY, CONTRACTED_ABSENT];
    as = await buildAuthorizationServer({
      issuer,
      serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
      approvalSessions: sessions,
      additionalAuthorizationDetailsTypes: { [KEYED]: keyed },
      derivationPolicy: { ...DERIVATION_POLICY, ceiling },
      authoritySources: {
        ...AUTHORITY_SOURCES,
        entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT], ceiling } : e)),
      },
      approvalFloor: APPROVAL_FLOOR,
      testClients: [
        {
          client_id: CLIENT,
          grant_types: ["authorization_code", "refresh_token", DEFERRED_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE],
          response_types: ["code"],
          redirect_uris: [REDIRECT_URI],
          token_endpoint_auth_method: "private_key_jwt",
          token_endpoint_auth_signing_alg: "ES256",
          jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
          authorization_details_types: ["mission_resource_access", KEYED],
        },
      ],
    } as never);
    server.on("request", as.provider.callback());
  });

  const clientAssertion = () =>
    new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
      .setIssuer(CLIENT)
      .setSubject(CLIENT)
      .setAudience(issuer)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(clientKey);

  /** POST /token as the client, with a DPoP proof of its one key, retrying once with a server nonce. */
  async function token(params: Record<string, string>): Promise<{ status: number; body: Json }> {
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
        body: new URLSearchParams({
          ...params,
          client_assertion: await clientAssertion(),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
    let res = await send();
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send(nonce);
    return { status: res.status, body: (await res.json()) as Json };
  }

  /** PAR, Bob's approval for Alice and the code grant: an active Mission of read-only authority, and its access token. */
  async function predecessor(): Promise<{ id: string; accessToken: string }> {
    const jar = new Map<string, string>();
    const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    const keep = (res: Response) => {
      for (const c of res.headers.getSetCookie()) {
        const [k, ...v] = (c.split(";")[0] as string).split("=");
        jar.set(k as string, v.join("="));
      }
    };
    const verifier = "write-bearing-verifier-0123456789-0123456789-0123456789";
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
        authorization_details: JSON.stringify([read(["payments:invoice.read"])]),
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    const parBody = (await par.json()) as Json;
    expect(par.status, JSON.stringify(parBody)).toBe(201);
    let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: String(parBody.request_uri) })}`, {
      redirect: "manual",
    });
    keep(res);
    let location = res.headers.get("location") as string;
    const uid = location.split("/interaction/")[1] as string;
    const headers = { ...floorApprovalHeaders(sessions, uid, cookie()), "content-type": "application/json" };
    const render_revision = await renderedRevision(issuer, uid, headers);
    res = await fetch(`${issuer}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({ decision: "approve", render_revision }),
    });
    keep(res);
    location = res.headers.get("location") as string;
    while (location?.startsWith(issuer)) {
      res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
      keep(res);
      location = res.headers.get("location") as string;
    }
    const issued = await token({
      grant_type: "authorization_code",
      code: new URL(location).searchParams.get("code") as string,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
      resource: RESOURCE,
    });
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const claims = decodeJwt(issued.body.access_token as string) as { mission: { id: string } };
    expect(as.kernel.get(claims.mission.id)?.subject.sub).toBe("alice");
    return { id: claims.mission.id, accessToken: issued.body.access_token as string };
  }

  /** A deferred Expansion of `pred` to `successor`: its deferral code. */
  async function expand(pred: { accessToken: string }, successor: Json[]): Promise<string> {
    const opened = await token({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices and vouchers", target_resources: [RESOURCE, HR], expires_at: EXPIRES_AT } }),
      authorization_details: JSON.stringify(successor),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    expect([opened.status, opened.body.error], JSON.stringify(opened.body)).toEqual([400, "authorization_pending"]);
    return opened.body.deferral_code as string;
  }

  /** Alice, the predecessor's Subject, as the Approver of its Expansion: she selects no Subject. */
  const aliceFor = (code: string) => floorApprovalHeaders(sessions, code, "", { sub: "alice", subject: null });

  it("refuses the decision of an Approver who is the Subject with the distinct-Approver refusal, before any rendering, and creates no successor", async () => {
    for (const [label, entry] of [
      ["absent actions", ABSENT],
      ["empty actions", EMPTY],
    ] as const) {
      const pred = await predecessor();
      const code = await expand(pred, [read(["payments:invoice.read"]), entry]);
      // The successor the review reads carries the entry as requested.
      expect(as.expansionDeferrals.pendingReview(code)?.successor, label).toContainEqual(entry);
      const before = as.kernel.allMissions().length;
      const res = await fetch(`${issuer}/expansions/deferrals/${code}/decide`, {
        method: "POST",
        headers: { ...aliceFor(code), "content-type": "application/json" },
        body: JSON.stringify({ decision: "approve" }),
      });
      expect([res.status, await res.json()], label).toEqual([
        403,
        { error: "approval_forbidden", error_description: "write-bearing authority requires a distinct approver" },
      ]);
      expect(as.kernel.allMissions().length, label).toBe(before);
      expect(as.kernel.get(pred.id)?.state, label).toBe("active");
    }
  });

  it("refuses the page to an Approver who is the Subject with the distinct-Approver refusal, rendering no revision", async () => {
    for (const [label, entry] of [
      ["absent actions", ABSENT],
      ["empty actions", EMPTY],
    ] as const) {
      const code = await expand(await predecessor(), [read(["payments:invoice.read"]), entry]);
      const page = await fetch(`${issuer}/expansions/deferrals/${code}`, { headers: { cookie: aliceFor(code).cookie as string } });
      const html = await page.text();
      expect(page.status, `${label}: ${html.slice(0, 300)}`).toBe(403);
      expect(html, label).toContain("write-bearing authority requires a distinct approver");
      expect(page.headers.get("x-approval-render-revision"), label).toBeNull();
    }
  });

  it("opens the deferral for an entry of another type naming no action at a resource with a resource contract, recording no contract in it, and refuses the Subject's decision as write-bearing (@spec resource-access#resource-contract, mission#other-types, D1494)", async () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, entry] of [
      ["absent actions", CONTRACTED_ABSENT],
      ["empty actions", CONTRACTED_EMPTY],
    ] as const) {
      const pred = await predecessor();
      const opened = await token({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: pred.accessToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices and vouchers", target_resources: [RESOURCE], expires_at: EXPIRES_AT } }),
        authorization_details: JSON.stringify([read(["payments:invoice.read"]), entry]),
        creation_request_id: crypto.randomUUID(),
        completion_mode: "deferred",
      });
      if (opened.status !== 400 || opened.body.error !== "authorization_pending") {
        outcomes[label] = { opened: [opened.status, opened.body.error] };
        continue;
      }
      const code = opened.body.deferral_code as string;
      // Carried as requested: no contract is recorded in another type's entry.
      const carried = as.expansionDeferrals.pendingReview(code)?.successor.filter((e) => (e as { type: string }).type === KEYED);
      const before = as.kernel.allMissions().length;
      const res = await fetch(`${issuer}/expansions/deferrals/${code}/decide`, {
        method: "POST",
        headers: { ...aliceFor(code), "content-type": "application/json" },
        body: JSON.stringify({ decision: "approve" }),
      });
      outcomes[label] = { opened: [400, "authorization_pending"], carried, decision: [res.status, await res.json()], created: as.kernel.allMissions().length - before };
    }
    const refused = [403, { error: "approval_forbidden", error_description: "write-bearing authority requires a distinct approver" }];
    expect(outcomes).toEqual({
      "absent actions": { opened: [400, "authorization_pending"], carried: [CONTRACTED_ABSENT], decision: refused, created: 0 },
      "empty actions": { opened: [400, "authorization_pending"], carried: [CONTRACTED_EMPTY], decision: refused, created: 0 },
    });
  });

  it("control: the Subject reviewing a read-only widening of its own Mission is shown the page", async () => {
    const code = await expand(await predecessor(), [read(["payments:invoice.read", "payments:vendor.read"])]);
    const page = await fetch(`${issuer}/expansions/deferrals/${code}`, { headers: { cookie: aliceFor(code).cookie as string } });
    expect(page.status, (await page.clone().text()).slice(0, 300)).toBe(200);
    expect(page.headers.get("x-approval-render-revision")).toBeTruthy();
  });
});

describe("an entry with absent or empty actions is write-bearing in the direct approval rule (@spec mission#approval-authentication, approval-governance#approval-policy, Stage 3 W1a, D1435)", () => {
  const ISS = "https://as.test";
  const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
  const BOB = { iss: ISS, sub: "bob" };
  const rule = parseDirectApprovalRule(
    directApprovalRuleFrom({
      floor: APPROVAL_FLOOR,
      knownSubjects: new Set(["alice", "bob"]),
      approverApprovesFor: new Map([["bob", new Set(["alice"])]]),
      approverRoleSubs: new Set(["bob"]),
      catalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["ap-agent"], ["bob"]),
    }).content,
  );
  const at = new Date().toISOString();
  /** Bob approving for himself, freshly authenticated on the browser surface: he holds write, so only his being the Subject can refuse. */
  const self = (authority: unknown[]) => ({
    approval_event_id: "apev-d1435",
    intent_hash: "h",
    approver: BOB,
    subject: BOB,
    source_root: "test-user-delegated",
    authority: authority as AuthorityEntry[],
    authentication: { acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 60, interactive: true },
  });

  it("denies an Approver who is the Subject for an entry with empty or absent actions, as write-bearing authority", () => {
    expect(rule.approvers.bob?.write).toBe(true);
    for (const [label, entry] of [
      ["absent actions", { type: "mission_resource_access", resource: RESOURCE }],
      ["empty actions", { type: "mission_resource_access", resource: RESOURCE, actions: [] }],
    ] as const) {
      expect(evaluateDirectApprovalRule(rule, self([entry]), at), label).toEqual({
        decision: "deny",
        reason: "write-bearing authority needs a distinct Approver holding write",
      });
    }
  });

  it("control: the same self-approval of classified read-only authority is approved", () => {
    expect(evaluateDirectApprovalRule(rule, self([{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }]), at)).toEqual({
      decision: "approve",
    });
  });
});
