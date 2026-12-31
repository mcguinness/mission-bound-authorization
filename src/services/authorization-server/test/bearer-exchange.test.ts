/**
 * @spec mission-base#exchange (W1a RC4, D1424): the same-Mission Token
 * Exchange where the configuration permits a Bearer exchange
 * (`bearerTokenExchange`), and where it does not.
 *
 * The base's holder rules: for a sender-constrained subject token, the
 * request's proof uses the key the token is bound to; for one that is not,
 * the client authenticates as a confidential client, so a public client
 * exchanges only sender-constrained subject tokens. A token issued for the
 * client's own use is bound to the key of the request's proof where there is
 * one. With the option on:
 *
 * | Subject token | Client | Proof | Result |
 * |---|---|---|---|
 * | Bearer | confidential | none | Bearer token, no `cnf` |
 * | Bearer | public | none or DPoP | refused at step 3 |
 * | Bearer | confidential | valid DPoP | bound to the proven key |
 * | DPoP-bound | either | matching | DPoP-bound token |
 * | DPoP-bound | either | none or another key | refused at step 3 |
 * | another sender constraint | either | any | refused at step 3 |
 *
 * An invalid proof is always refused `invalid_dpop_proof`, and a client
 * registered `dpop_bound_access_tokens` always presents one. Only an
 * exchange past steps 1 to 3 learns that its Mission has ended. No exchange
 * issues a refresh token or opens a lineage. With the option off, every
 * exchange presents DPoP, as before.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { payEntry } from "./payment-type.helper.js";
import {
  approvedMission,
  type DpopKeys,
  dpopProof,
  introspect,
  type Json,
  newKeys,
  PAY_AGENT,
  PAY_DPOP_REQUIRED,
  PAY_PUBLIC,
  PAY_SECRET,
  type PayHarness,
  payAssembly,
  payServers,
  RS_A,
  redeem,
  token,
} from "./registered-type-as.helper.js";

const ENTRY = payEntry(RS_A, 50000);
/** The AS's access-token signing key, injected so a test can mint a token bound by another mechanism. */
const tokenKeys = await generateKeyPair("RS256", { extractable: true });

let on: PayHarness;
let off: PayHarness;

beforeAll(async () => {
  on = await payAssembly({ extra: { bearerTokenExchange: true, testTokenSigningJwk: await exportJWK(tokenKeys.privateKey) } });
  off = await payAssembly();
});

afterAll(async () => {
  for (const s of payServers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

/** A Mission of `client` and its first access token: Bearer where `k` is undefined, DPoP-bound to `k` otherwise. */
async function subjectToken(h: PayHarness, client: string, k?: DpopKeys): Promise<{ token: string; missionId: string }> {
  const { code, missionId } = await approvedMission(h, [ENTRY], RS_A, client);
  const issued = await redeem(h, code, k, RS_A, client);
  expect(issued.status, JSON.stringify(issued.body)).toBe(200);
  expect(issued.body.token_type).toBe(k ? "DPoP" : "Bearer");
  return { token: String(issued.body.access_token), missionId };
}

/** The same-Mission exchange of `subject` as `client`, with `proof` as `token` takes it. */
const exchange = (h: PayHarness, subject: string, proof: DpopKeys | string | undefined, client: string) =>
  token(h, { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, subject_token: subject, subject_token_type: ACCESS_TOKEN_TOKEN_TYPE }, proof, client);

/** The exchange issued one access token for the Mission's entry: of `tokenType`, with no refresh token, under the subject token's grant. */
async function expectIssued(h: PayHarness, res: { status: number; body: Json }, subject: string, tokenType: "Bearer" | "DPoP", label: string): Promise<Json> {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(200);
  expect(res.body.token_type, label).toBe(tokenType);
  expect(res.body.issued_token_type, label).toBe(ACCESS_TOKEN_TOKEN_TYPE);
  expect(res.body, label).not.toHaveProperty("refresh_token");
  expect(res.body.authorization_details, label).toEqual([ENTRY]);
  const claims = decodeJwt(String(res.body.access_token));
  expect(claims.authorization_details, label).toEqual([ENTRY]);
  // No new lineage: the issued token's issuance is recorded under the subject token's own grant.
  const issuedAt = h.as.tokenIssuanceStore.resolve(h.issuer, String(claims.jti));
  const subjectAt = h.as.tokenIssuanceStore.resolve(h.issuer, String(decodeJwt(subject).jti));
  expect(issuedAt?.grantId, label).toBeTruthy();
  expect(issuedAt?.grantId, label).toBe(subjectAt?.grantId);
  return claims;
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

const PUBLIC_REFUSAL = "a subject_token that is not sender-constrained is exchanged only by an authenticated confidential client";
const NO_PROOF = "subject_token is DPoP-bound; the request carries no DPoP proof of its key";
const WRONG_KEY = "possession proof does not match the subject_token confirmation key";

describe("the same-Mission exchange where a Bearer exchange is permitted (@spec mission-base#exchange, RFC 9449 Section 5.2, D1424)", () => {
  it("issues a Bearer token, with no cnf and no refresh token and under the subject token's grant, to an authenticated confidential client exchanging a subject token that is not sender-constrained without a proof", async () => {
    for (const client of [PAY_SECRET, PAY_AGENT]) {
      const subject = await subjectToken(on, client);
      expect(decodeJwt(subject.token)).not.toHaveProperty("cnf");
      const res = await exchange(on, subject.token, undefined, client);
      const claims = await expectIssued(on, res, subject.token, "Bearer", client);
      expect(claims, client).not.toHaveProperty("cnf");
      const intro = await introspect(on, String(res.body.access_token));
      expect(intro.active, client).toBe(true);
      expect(intro, client).not.toHaveProperty("cnf");
      expect(intro.authorization_details, client).toEqual([ENTRY]);
    }
  });

  it("binds the token to the proven key where the confidential client exchanging a subject token that is not sender-constrained presents a valid DPoP proof", async () => {
    const subject = await subjectToken(on, PAY_SECRET);
    const k = await newKeys();
    const claims = await expectIssued(on, await exchange(on, subject.token, k, PAY_SECRET), subject.token, "DPoP", "bound to the proof");
    expect(claims.cnf).toEqual({ jkt: await calculateJwkThumbprint(k.jwk) });
  });

  it("refuses a public client exchanging a subject token that is not sender-constrained, with or without a DPoP proof, invalid_request at step 3 with no Mission member, even under an ended Mission; a confidential client past step 3 learns the Mission ended", async () => {
    const subject = await subjectToken(on, PAY_PUBLIC);
    expectRefused(await exchange(on, subject.token, undefined, PAY_PUBLIC), "invalid_request", PUBLIC_REFUSAL, "public, no proof");
    expectRefused(await exchange(on, subject.token, await newKeys(), PAY_PUBLIC), "invalid_request", PUBLIC_REFUSAL, "public, DPoP");
    on.as.kernel.transition(subject.missionId, "revoke");
    expectRefused(await exchange(on, subject.token, undefined, PAY_PUBLIC), "invalid_request", PUBLIC_REFUSAL, "public, ended Mission");

    const confidential = await subjectToken(on, PAY_SECRET);
    on.as.kernel.transition(confidential.missionId, "revoke");
    const ended = await exchange(on, confidential.token, undefined, PAY_SECRET);
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body.mission_error).toBe("revoked");
    expect(ended.body).not.toHaveProperty("access_token");
  });

  it("refuses a confidential client exchanging another client's subject token that is not sender-constrained, with or without a DPoP proof, invalid_request with no Mission member, even under an ended Mission; its own client is issued a Bearer token", async () => {
    const subject = await subjectToken(on, PAY_AGENT);
    expect(decodeJwt(subject.token)).not.toHaveProperty("cnf");
    const NOT_ITS_CLIENT = "subject_token was not issued to the requesting client";
    expectRefused(await exchange(on, subject.token, undefined, PAY_SECRET), "invalid_request", NOT_ITS_CLIENT, "another client, no proof");
    expectRefused(await exchange(on, subject.token, await newKeys(), PAY_SECRET), "invalid_request", NOT_ITS_CLIENT, "another client, DPoP");
    await expectIssued(on, await exchange(on, subject.token, undefined, PAY_AGENT), subject.token, "Bearer", "its own client");
    on.as.kernel.transition(subject.missionId, "revoke");
    expectRefused(await exchange(on, subject.token, undefined, PAY_SECRET), "invalid_request", NOT_ITS_CLIENT, "another client, ended Mission");
  });

  it("issues a DPoP-bound token for a DPoP-bound subject token with a proof under its key, to a confidential or a public client", async () => {
    for (const client of [PAY_SECRET, PAY_PUBLIC]) {
      const k = await newKeys();
      const subject = await subjectToken(on, client, k);
      const claims = await expectIssued(on, await exchange(on, subject.token, k, client), subject.token, "DPoP", client);
      expect(claims.cnf, client).toEqual({ jkt: await calculateJwkThumbprint(k.jwk) });
    }
  });

  it("refuses a DPoP-bound subject token without a proof, or with a proof under another key, invalid_request at step 3 with no Mission member, even under an ended Mission", async () => {
    for (const client of [PAY_SECRET, PAY_PUBLIC]) {
      const k = await newKeys();
      const subject = await subjectToken(on, client, k);
      expectRefused(await exchange(on, subject.token, undefined, client), "invalid_request", NO_PROOF, `${client}: no proof`);
      expectRefused(await exchange(on, subject.token, await newKeys(), client), "invalid_request", WRONG_KEY, `${client}: another key`);
      on.as.kernel.transition(subject.missionId, "revoke");
      expectRefused(await exchange(on, subject.token, undefined, client), "invalid_request", NO_PROOF, `${client}: no proof, ended`);
      expectRefused(await exchange(on, subject.token, await newKeys(), client), "invalid_request", WRONG_KEY, `${client}: another key, ended`);
    }
  });

  it("refuses a subject token bound by another sender-constraint mechanism invalid_request at step 3, with or without a proof", async () => {
    const subject = await subjectToken(on, PAY_SECRET);
    const header = decodeProtectedHeader(subject.token);
    const x5t = await new SignJWT({ ...decodeJwt(subject.token), cnf: { "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2" } })
      .setProtectedHeader(header as never)
      .sign(tokenKeys.privateKey);
    const why = "subject_token's sender constraint is not a DPoP key this exchange can verify";
    expectRefused(await exchange(on, x5t, undefined, PAY_SECRET), "invalid_request", why, "no proof");
    expectRefused(await exchange(on, x5t, await newKeys(), PAY_SECRET), "invalid_request", why, "DPoP");
    // A public client's subject token bound by another mechanism: the same refusal (Stage 3 W1a review).
    const k = await newKeys();
    const publicSubject = await subjectToken(on, PAY_PUBLIC, k);
    const publicX5t = await new SignJWT({ ...decodeJwt(publicSubject.token), cnf: { "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2" } })
      .setProtectedHeader(decodeProtectedHeader(publicSubject.token) as never)
      .sign(tokenKeys.privateKey);
    expectRefused(await exchange(on, publicX5t, undefined, PAY_PUBLIC), "invalid_request", why, "public, no proof");
    expectRefused(await exchange(on, publicX5t, k, PAY_PUBLIC), "invalid_request", why, "public, DPoP under the original key");
    // The re-signed token is otherwise the subject token: with its own cnf absent it is exchanged.
    const bare = await new SignJWT(decodeJwt(subject.token)).setProtectedHeader(header as never).sign(tokenKeys.privateKey);
    await expectIssued(on, await exchange(on, bare, undefined, PAY_SECRET), bare, "Bearer", "re-signed, unbound");
  });

  it("refuses an invalid DPoP proof invalid_dpop_proof, never as a Bearer exchange: malformed, empty, or replayed", async () => {
    const subject = await subjectToken(on, PAY_SECRET);
    const refused = (res: { status: number; body: Json }, description: string, label: string) => expectRefused(res, "invalid_dpop_proof", description, label);
    refused(await exchange(on, subject.token, "not-a-proof", PAY_SECRET), "invalid DPoP proof", "malformed");
    refused(await exchange(on, subject.token, "", PAY_SECRET), "DPoP proof JWT required", "empty");
    const k = await newKeys();
    const proof = await dpopProof(on, k);
    await expectIssued(on, await exchange(on, subject.token, proof, PAY_SECRET), subject.token, "DPoP", "first use of the proof");
    refused(await exchange(on, subject.token, proof, PAY_SECRET), "DPoP proof jti missing or replayed", "replayed");
  });

  it("requires a DPoP proof of a client registered dpop_bound_access_tokens whatever the configuration: refused invalid_dpop_proof without one, and issued with one", async () => {
    const k = await newKeys();
    const subject = await subjectToken(on, PAY_DPOP_REQUIRED, k);
    // A subject token that is not sender-constrained, which this confidential
    // client could otherwise exchange without a proof: still refused without one.
    const unboundClaims: Record<string, unknown> = { ...decodeJwt(subject.token) };
    delete unboundClaims.cnf;
    const unbound = await new SignJWT(unboundClaims).setProtectedHeader(decodeProtectedHeader(subject.token) as never).sign(tokenKeys.privateKey);
    expectRefused(await exchange(on, unbound, undefined, PAY_DPOP_REQUIRED), "invalid_dpop_proof", "DPoP proof JWT required", "unbound subject, no proof");
    expectRefused(await exchange(on, subject.token, undefined, PAY_DPOP_REQUIRED), "invalid_dpop_proof", "DPoP proof JWT required", "no proof");
    await expectIssued(on, await exchange(on, subject.token, k, PAY_DPOP_REQUIRED), subject.token, "DPoP", "with its proof");
  });
});

describe("the same-Mission exchange where no Bearer exchange is configured (@spec mission-base#exchange, D1424)", () => {
  it("refuses a subject token that is not sender-constrained as before: invalid_dpop_proof without a proof, invalid_request with one, whatever the client", async () => {
    for (const client of [PAY_SECRET, PAY_AGENT]) {
      const subject = await subjectToken(off, client);
      expectRefused(await exchange(off, subject.token, undefined, client), "invalid_dpop_proof", "DPoP proof JWT required", `${client}: no proof`);
      expectRefused(await exchange(off, subject.token, await newKeys(), client), "invalid_request", "subject_token is not sender-constrained (no cnf)", `${client}: DPoP`);
    }
  });

  it("still exchanges a DPoP-bound subject token under its key, and refuses one without a proof invalid_dpop_proof", async () => {
    const k = await newKeys();
    const subject = await subjectToken(off, PAY_SECRET, k);
    expectRefused(await exchange(off, subject.token, undefined, PAY_SECRET), "invalid_dpop_proof", "DPoP proof JWT required", "no proof");
    await expectIssued(off, await exchange(off, subject.token, k, PAY_SECRET), subject.token, "DPoP", "with its proof");
  });
});
