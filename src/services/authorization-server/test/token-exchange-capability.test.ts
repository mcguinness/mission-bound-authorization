/**
 * @spec mission-base#exchange, mission-base#exchange-types (Stage 3 W1a RC6,
 * D1424): Token Exchange alone (the `token-exchange` capability) on the
 * base-only configuration, the configuration that advertises
 * `mission_supported` with the exchange (base-metadata.test.ts).
 *
 * It serves the base's same-Mission exchange and selects no exchange token
 * type a profile defines, nor any other operation: each is refused
 * `invalid_request` as a recognized operation this deployment does not
 * support, issuing nothing, and the JWT bearer grant is not registered.
 *
 * There the base's exchange checks run in order, and each adjacent pair of
 * steps is answered by the earlier failure: 1 before 2, 2 before 3, 3 before
 * 4, 4 before 5, and 5 before 6. Each pair is shown beside its controls: the
 * later step failing alone answers differently.
 *
 * The file runs on a controlled clock (D1091). The last describe moves it
 * forward past its own subject tokens' expiry; every case after a move
 * creates its own Mission.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { capabilityEnabled, TOKEN_EXCHANGE_CAPABILITIES } from "../src/adapters/capabilities.js";
import { CHILD_JWT_BEARER_GRANT_TYPE } from "../src/adapters/child-grant.js";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DESIGNATION_TOKEN_TYPE } from "../src/adapters/delegation-exchange.js";
import { DISPATCH_HANDOFF_TOKEN_TYPE } from "../src/adapters/dispatch-handoff.js";
import { IDENTITY_CONTINUATION_TOKEN_TYPE } from "../src/kernel/continuation-assertion.js";
import { ID_JAG_TOKEN_TYPE } from "../src/kernel/cross-domain.js";
import { payEntry } from "./payment-type.helper.js";
import {
  approvedMission,
  type DpopKeys,
  type Json,
  newKeys,
  PAY_AGENT,
  PAY_PUBLIC,
  PAY_SECRET,
  type PayHarness,
  payAssembly,
  payServers,
  RS_A,
  RS_B,
  redeem,
  token,
} from "./registered-type-as.helper.js";

const ENTRY = payEntry(RS_A, 50000);
/** The Chain Presentation token type (cross-org delegation). */
const CHAIN_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:mission-delegation-chain";
/** The AS's access-token signing key, injected so a test can mint a token the AS signed but did not issue. */
const tokenKeys = await generateKeyPair("RS256", { extractable: true });
/** A key the AS does not hold. */
const foreignKeys = await generateKeyPair("RS256", { extractable: true });

let h: PayHarness;

beforeAll(async () => {
  h = await payAssembly({ extra: { testTokenSigningJwk: await exportJWK(tokenKeys.privateKey) } });
});

afterAll(async () => {
  for (const s of payServers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

/** A Mission of PAY_AGENT for `entries` and its first access token, DPoP-bound to a fresh key. */
async function subject(entries: readonly Json[] = [ENTRY]): Promise<{ token: string; missionId: string; k: DpopKeys }> {
  const k = await newKeys();
  const { code, missionId } = await approvedMission(h, entries, RS_A, PAY_AGENT);
  const issued = await redeem(h, code, k, RS_A, PAY_AGENT);
  expect(issued.status, JSON.stringify(issued.body)).toBe(200);
  expect(issued.body.token_type).toBe("DPoP");
  return { token: String(issued.body.access_token), missionId, k };
}

/** The same-Mission exchange of `subjectToken` as `client` under `k`, with `extra` parameters. */
const exchange = (subjectToken: string, k: DpopKeys, client = PAY_AGENT, extra: Record<string, string | string[]> = {}) =>
  token(h, { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, subject_token: subjectToken, subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, resource: RS_A, ...extra }, k, client);

/** `token` re-signed with `claims` over its own: under the AS's key, or under `key` with `kid`. */
async function resigned(original: string, claims: Json, key = tokenKeys.privateKey, kid?: string): Promise<string> {
  const header = decodeProtectedHeader(original);
  return new SignJWT({ ...decodeJwt(original), ...claims }).setProtectedHeader({ ...header, ...(kid ? { kid } : {}) } as never).sign(key);
}

/** Refused `error` for `description`, with no token and no Mission member. */
function expectRefused(res: { status: number; body: Json }, error: string, description: string, label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(400);
  expect(res.body.error, label).toBe(error);
  expect(res.body.error_description, label).toBe(description);
  expect(res.body, label).not.toHaveProperty("access_token");
  expect(res.body, label).not.toHaveProperty("mission_error");
  expect(res.body, label).not.toHaveProperty("mission_refusal");
}

/** Refused `invalid_request` by issuance gating: the Mission's end in `mission_error`, and no token. */
function expectEnded(res: { status: number; body: Json }, ended: string, label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(400);
  expect(res.body.error, label).toBe("invalid_request");
  expect(res.body.mission_error, label).toBe(ended);
  expect(res.body, label).not.toHaveProperty("access_token");
}

/** The issued same-Mission access token: the entry, no refresh token. */
function expectIssued(res: { status: number; body: Json }, entries: readonly Json[], label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(200);
  expect(res.body.issued_token_type, label).toBe(ACCESS_TOKEN_TOKEN_TYPE);
  expect(res.body, label).not.toHaveProperty("refresh_token");
  expect(decodeJwt(String(res.body.access_token)).authorization_details, label).toEqual(entries);
}

const NOT_ISSUED_TO_CLIENT = "subject_token was not issued to the requesting client";
const WRONG_KEY = "possession proof does not match the subject_token confirmation key";
const EXPIRED = "subject_token has expired";
const disabled = (capability: string) => `this token exchange (${capability}) is not enabled on this deployment`;

/** Move the controlled clock past `subjectToken`'s expiry. */
function pastExpiry(subjectToken: string): void {
  const exp = decodeJwt(subjectToken).exp as number;
  controlledClock.advance(exp * 1000 - Date.now() + 2000);
  expect(Date.now()).toBeGreaterThan(exp * 1000);
}

describe("Token Exchange alone on the base-only configuration selects only the same-Mission exchange (@spec mission-base#exchange, mission-base#exchange-types, Stage 3 W1a RC6, D1424)", () => {
  it("serves the same-Mission exchange, and refuses invalid_request, issuing nothing, each exchange token type a profile defines and each other operation: the designation and its redemption, the handoff grant, the child's JWT authorization grant, a Chain Presentation, an Identity Continuation Assertion and an Expansion; the JWT bearer grant is unsupported_grant_type", async () => {
    const { token: at, missionId, k } = await subject();
    const before = h.as.kernel.get(missionId)?.derivation_count;
    const tx = (params: Record<string, string>) => token(h, { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, ...params }, k, PAY_AGENT);
    const refusals: [string, Record<string, string>, string][] = [
      ["designation", { subject_token: at, subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, requested_token_type: DESIGNATION_TOKEN_TYPE, audience: PAY_SECRET }, disabled("delegation")],
      ["designation redemption", { subject_token: at, subject_token_type: DESIGNATION_TOKEN_TYPE }, disabled("delegation")],
      ["handoff grant", { subject_token: at, subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE, audience: PAY_SECRET }, disabled("templates")],
      ["handoff grant as a subject", { subject_token: at, subject_token_type: DISPATCH_HANDOFF_TOKEN_TYPE }, "a handoff grant is redeemed with the JWT bearer grant, never as a subject_token"],
      ["child's JWT authorization grant", { subject_token: at, subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, requested_token_type: JWT_TOKEN_TYPE, resource: RS_A }, disabled("child-delegation")],
      ["Chain Presentation", { subject_token: at, subject_token_type: CHAIN_TOKEN_TYPE, resource: RS_A }, disabled("cross-org")],
      ["Identity Continuation Assertion", { subject_token: at, subject_token_type: IDENTITY_CONTINUATION_TOKEN_TYPE, requested_token_type: ID_JAG_TOKEN_TYPE, audience: RS_A }, disabled("continuation")],
      ["Expansion", { subject_token: at, subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, resource: RS_A, mission_intent: "{}" }, disabled("expansion")],
    ];
    for (const [label, params, description] of refusals) expectRefused(await tx(params), "invalid_request", description, label);
    const bearer = await token(h, { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: at }, k, PAY_AGENT);
    expect(bearer.status, JSON.stringify(bearer.body)).toBe(400);
    expect(bearer.body.error).toBe("unsupported_grant_type");
    expect(bearer.body).not.toHaveProperty("access_token");
    expect(h.as.kernel.get(missionId)?.derivation_count).toBe(before);
    // The same-Mission exchange is served, under the same token.
    expectIssued(await exchange(at, k), [ENTRY], "same-Mission exchange");
  });

  it("is not offered without it: the issuance-only configuration answers unsupported_grant_type for the same-Mission exchange, with no token or Mission member", async () => {
    const without = await payAssembly({ capabilities: ["introspection", "revocation-propagation", "derivation-limits"] });
    const k = await newKeys();
    const { code } = await approvedMission(without, [ENTRY]);
    const issued = await redeem(without, code, k);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const res = await token(
      without,
      { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, subject_token: String(issued.body.access_token), subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, resource: RS_A },
      k,
    );
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("unsupported_grant_type");
    expect(res.body).not.toHaveProperty("access_token");
    expect(res.body).not.toHaveProperty("mission_error");
  });

  // Six assemblies, each with its own server: past the default 5 seconds under load.
  it("is served wherever a profile registering the exchange grant is enabled without it, as the effective capabilities report (D1429, Stage 3 W1a review)", async () => {
    // Capabilities a profile needs beside it, none of which registers the exchange grant.
    const PREREQUISITES: Record<string, string[]> = { expansion: ["token-revocation"] };
    for (const profile of TOKEN_EXCHANGE_CAPABILITIES.filter((c) => c !== "token-exchange")) {
      // A profile's creation paths take a Mission Intent, which the base-only layers do not implement.
      const capabilities = ["introspection", "revocation-propagation", "derivation-limits", profile, ...(PREREQUISITES[profile] ?? [])];
      // The effective capabilities report the exchange the server then serves.
      expect(capabilityEnabled({ capabilities: new Set(capabilities) } as never, "token-exchange"), profile).toBe(true);
      const served = await payAssembly({ capabilities, layers: "intent-optional" });
      const k = await newKeys();
      const { code } = await approvedMission(served, [ENTRY]);
      const issued = await redeem(served, code, k);
      expect(issued.status, `${profile}: ${JSON.stringify(issued.body)}`).toBe(200);
      const res = await token(
        served,
        { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, subject_token: String(issued.body.access_token), subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, resource: RS_A },
        k,
      );
      expectIssued(res, [ENTRY], profile);
    }
  }, 60_000);
});

describe("the base's exchange checks in order on the base-only configuration with Token Exchange alone, steps 1 to 4 (@spec mission-base#exchange, Stage 3 W1a RC6, D1424)", () => {
  it("step 1 before step 2: a subject token this AS did not issue, one with no Mission, or one whose entry fails its type's definition, presented by another client with the token's key, is refused for itself, not for the client; the issued token presented so answers step 2", async () => {
    const { token: at, k } = await subject();
    const step1: [string, string, string][] = [
      ["another issuer's signature", await resigned(at, {}, foreignKeys.privateKey, "foreign-key"), "subject_token is not signed by this AS's access-token key"],
      ["no Mission", await resigned(at, { mission: undefined }), "subject_token is missing the mission claim"],
      ["an entry failing its definition", await resigned(at, { authorization_details: [{ ...ENTRY, max_minor: 0 }] }), "subject_token carries no readable authorization_details"],
    ];
    for (const [label, presented, description] of step1) {
      expect(decodeJwt(presented).client_id, label).toBe(PAY_AGENT);
      // Steps 1 and 2 both fail: step 1 answers.
      expectRefused(await exchange(presented, k, PAY_SECRET), "invalid_request", description, `${label}, another client`);
      // Step 1 alone fails: the same answer.
      expectRefused(await exchange(presented, k, PAY_AGENT), "invalid_request", description, `${label}, the Mission's client`);
    }
    // Step 2 alone fails: the issued token presented by another client with its key.
    expectRefused(await exchange(at, k, PAY_SECRET), "invalid_request", NOT_ISSUED_TO_CLIENT, "the issued token, another client");
  });

  it("step 2 before step 3: the subject token presented by another client, confidential or public, under a key other than its own, is refused as not its client's, not for the key; its own client under that key is refused for the key", async () => {
    const { token: at, k } = await subject();
    const other = await newKeys();
    for (const client of [PAY_SECRET, PAY_PUBLIC]) {
      // Steps 2 and 3 both fail: step 2 answers.
      expectRefused(await exchange(at, other, client), "invalid_request", NOT_ISSUED_TO_CLIENT, `${client} under another key`);
      // Step 2 alone fails: the same answer.
      expectRefused(await exchange(at, k, client), "invalid_request", NOT_ISSUED_TO_CLIENT, `${client} under the token's key`);
    }
    // Step 3 alone fails.
    expectRefused(await exchange(at, other, PAY_AGENT), "invalid_request", WRONG_KEY, "the Mission's client under another key");
    expectIssued(await exchange(at, k, PAY_AGENT), [ENTRY], "the Mission's client under the token's key");
  });

  it("step 3 before step 4: under a revoked Mission, a proof under another key is refused for the key with no Mission member, so the request learns nothing of the Mission; with the token's key the Mission's end answers in mission_error", async () => {
    const { token: at, missionId, k } = await subject();
    h.as.kernel.transition(missionId, "revoke");
    // Steps 3 and 4 both fail: step 3 answers, with no Mission member.
    expectRefused(await exchange(at, await newKeys(), PAY_AGENT), "invalid_request", WRONG_KEY, "revoked, another key");
    // Step 4 alone fails: issuance gating answers with the Mission's end.
    expectEnded(await exchange(at, k, PAY_AGENT), "revoked", "revoked, the token's key");
  });

  it("step 4 before step 6: under a revoked Mission, a request the subset step refuses, for an amount beyond the approval, an entry failing its type's definition, or an audience the entry does not name, answers the Mission's end", async () => {
    const { token: at, missionId, k } = await subject();
    const sixth: [string, Record<string, string>, string, string][] = [
      ["beyond the approval", { authorization_details: JSON.stringify([payEntry(RS_A, 60000)]) }, "invalid_authorization_details", "requested authorization_details exceed the presented token's authority"],
      [
        "failing its definition",
        { authorization_details: JSON.stringify([{ ...ENTRY, max_minor: 0 }]) },
        "invalid_authorization_details",
        "authorization_details entry fails the definition of its type: max_minor must be a positive safe integer",
      ],
    ];
    // Step 6 alone fails while the Mission is active.
    for (const [label, extra, error, description] of sixth) expectRefused(await exchange(at, k, PAY_AGENT, extra), error, description, `active, ${label}`);
    const target = await exchange(at, k, PAY_AGENT, { resource: RS_B });
    expect(target.status, JSON.stringify(target.body)).toBe(400);
    expect(target.body.error).toBe("invalid_target");
    expect(target.body).not.toHaveProperty("mission_error");
    h.as.kernel.transition(missionId, "revoke");
    // Steps 4 and 6 both fail: step 4 answers.
    for (const [label, extra] of sixth) expectEnded(await exchange(at, k, PAY_AGENT, extra), "revoked", `revoked, ${label}`);
    expectEnded(await exchange(at, k, PAY_AGENT, { resource: RS_B }), "revoked", "revoked, another audience");
  });
});

describe("the same-Mission exchange with no request is bounded by the Mission's effective authority as well as the presented token (@spec mission-base#subset, mission-base#exchange, D1424)", () => {
  it("refuses invalid_grant, issuing nothing, a token the AS signed for more than the Mission approves, though its issuance is recorded; the issued token's own entry is exchanged as it stands", async () => {
    const { token: at, k } = await subject();
    const beyond = await resigned(at, { authorization_details: [payEntry(RS_A, 60000)] });
    const res = await exchange(beyond, k);
    expectRefused(res, "invalid_grant", "the presented authority is no longer within the Mission's effective authority", "60000 of an approved 50000");
    expectIssued(await exchange(at, k), [ENTRY], "the issued token");
  });
});

describe("the base's exchange checks in order on the base-only configuration with Token Exchange alone, steps 4 to 6 (@spec mission-base#exchange, Stage 3 W1a RC6, D1424)", () => {
  it("step 4 before step 5: an expired subject token under a revoked Mission answers the Mission's end in mission_error; the same expiry under an active Mission answers the token's expiry with no Mission member", async () => {
    const revoked = await subject();
    const active = await subject();
    h.as.kernel.transition(revoked.missionId, "revoke");
    pastExpiry(revoked.token);
    pastExpiry(active.token);
    expect(h.as.kernel.get(active.missionId)?.state).toBe("active");
    // Steps 4 and 5 both fail: step 4 answers.
    expectEnded(await exchange(revoked.token, revoked.k), "revoked", "expired under a revoked Mission");
    // Step 5 alone fails.
    expectRefused(await exchange(active.token, active.k), "invalid_request", EXPIRED, "expired under an active Mission");
  });

  it("step 5 before step 6: an expired subject token under an active Mission, with a request the subset step refuses, answers the token's expiry; a valid token with the same requests answers the subset step's own codes", async () => {
    const expired = await subject();
    pastExpiry(expired.token);
    const valid = await subject();
    const sixth: [string, Record<string, string>, string, string][] = [
      ["beyond the approval", { authorization_details: JSON.stringify([payEntry(RS_A, 60000)]) }, "invalid_authorization_details", "requested authorization_details exceed the presented token's authority"],
      [
        "failing its definition",
        { authorization_details: JSON.stringify([{ ...ENTRY, max_minor: 0 }]) },
        "invalid_authorization_details",
        "authorization_details entry fails the definition of its type: max_minor must be a positive safe integer",
      ],
      [
        "an unregistered type",
        { authorization_details: JSON.stringify([{ ...ENTRY, type: "unregistered_payment" }]) },
        "invalid_authorization_details",
        "unsupported authorization details type: unregistered_payment",
      ],
    ];
    for (const [label, extra, error, description] of sixth) {
      // Steps 5 and 6 both fail: step 5 answers.
      expectRefused(await exchange(expired.token, expired.k, PAY_AGENT, extra), "invalid_request", EXPIRED, `expired, ${label}`);
      // Step 6 alone fails.
      expectRefused(await exchange(valid.token, valid.k, PAY_AGENT, extra), error, description, `valid, ${label}`);
    }
    expectRefused(await exchange(expired.token, expired.k, PAY_AGENT, { resource: RS_B }), "invalid_request", EXPIRED, "expired, another audience");
    const target = await exchange(valid.token, valid.k, PAY_AGENT, { resource: RS_B });
    expect(target.status, JSON.stringify(target.body)).toBe(400);
    expect(target.body.error).toBe("invalid_target");
    expectIssued(await exchange(valid.token, valid.k), [ENTRY], "valid, within");
  });

  it("the request's own target and authorization_details refusals belong to step 6: a subject token this AS did not issue answers step 1, an ended Mission step 4 and an expired token step 5, whatever targets or authorization_details the request carries; a valid token answers each for the request (Stage 3 W1a review)", async () => {
    const several = "a narrowing exchange names at most one target";
    const requests: [string, Record<string, string | string[]>, string, string][] = [
      ["two different targets", { audience: RS_B }, "invalid_target", "resource and audience name different targets"],
      ["a repeated resource", { resource: [RS_A, RS_B] }, "invalid_target", several],
      ["a repeated audience", { audience: [RS_A, RS_B] }, "invalid_target", several],
      ["authorization_details that does not parse", { authorization_details: "[{" }, "invalid_request", "authorization_details must be a JSON array"],
      ["authorization_details that is not an array", { authorization_details: JSON.stringify(ENTRY) }, "invalid_request", "authorization_details must be a JSON array"],
    ];
    const expired = await subject();
    pastExpiry(expired.token);
    const { token: at, missionId, k } = await subject();
    const foreign = await resigned(at, {}, foreignKeys.privateKey, "foreign-key");
    for (const [label, extra, error, description] of requests) {
      // Steps 1 and 6 both fail: step 1 answers.
      expectRefused(await exchange(foreign, k, PAY_AGENT, extra), "invalid_request", "subject_token is not signed by this AS's access-token key", `not issued, ${label}`);
      // Steps 5 and 6 both fail: step 5 answers.
      expectRefused(await exchange(expired.token, expired.k, PAY_AGENT, extra), "invalid_request", EXPIRED, `expired, ${label}`);
      // Step 6 alone fails.
      expectRefused(await exchange(at, k, PAY_AGENT, extra), error, description, `valid, ${label}`);
    }
    h.as.kernel.transition(missionId, "revoke");
    // Steps 4 and 6 both fail: step 4 answers with the Mission's end.
    for (const [label, extra] of requests) expectEnded(await exchange(at, k, PAY_AGENT, extra), "revoked", `revoked, ${label}`);
  });

  it("every other exchange keeps the duplicate-parameter refusal of a repeated resource or audience, ahead of its own checks (Stage 3 W1a review)", async () => {
    const { token: at, k } = await subject();
    const tx = (params: Record<string, string | string[]>) => token(h, { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, subject_token: at, ...params }, k, PAY_AGENT);
    for (const [label, params] of [
      ["an Expansion", { subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, mission_intent: "{}" }],
      ["a designation", { subject_token_type: ACCESS_TOKEN_TOKEN_TYPE, requested_token_type: DESIGNATION_TOKEN_TYPE }],
      ["an Identity Continuation Assertion", { subject_token_type: IDENTITY_CONTINUATION_TOKEN_TYPE, requested_token_type: ID_JAG_TOKEN_TYPE }],
    ] as const) {
      expectRefused(await tx({ ...params, audience: [PAY_SECRET, RS_A] }), "invalid_request", "'audience' parameter must not be provided twice", `${label}, audience`);
      if (label !== "an Identity Continuation Assertion") {
        expectRefused(await tx({ ...params, resource: [RS_A, RS_B] }), "invalid_request", "'resource' parameter must not be provided twice", `${label}, resource`);
      }
    }
  });

  it("step 4 before step 5 where the token expires with its Mission: past the Mission's expiry, the expired token answers the Mission's end, mission_error expired", async () => {
    const { token: at, missionId, k } = await subject();
    const mission = h.as.kernel.get(missionId);
    const expiresAt = Date.parse(String(mission?.expires_at));
    expect(expiresAt).toBeGreaterThan(Date.now());
    controlledClock.advance(expiresAt - Date.now() + 2000);
    expect(Date.now()).toBeGreaterThan((decodeJwt(at).exp as number) * 1000);
    expectEnded(await exchange(at, k), "expired", "past the Mission's expiry");
  });
});
