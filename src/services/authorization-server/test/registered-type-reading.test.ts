/**
 * @spec mission-base#subset, mission-base#token-response,
 * mission-base#introspection, mission-base#exchange (W1a RC1, D1424): the
 * reference authorization server reads an entry of a deployment-defined
 * type that names its audiences by `locations` and carries no `resource`, at
 * every base step that reads authority: approval, the token response, the
 * access token, introspection and the same-Mission exchange. Each such
 * entry is read by its own type's definition, and applies to an audience
 * only where its `locations` name it, compared as strings.
 *
 * Only the authorization server registers the type. A resource server's
 * reader, which passes no registration, still refuses the entry.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { CredentialAuthorityError, entryOverlapsResource, parseCredentialAuthority, readMissionAccessProfile } from "@mission/core";
import { decodeJwt } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, presentedTokenAuthority, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { audienceReferences, derivedAudiences, mappedAudiences } from "../src/kernel/approved-audience.js";
import type { AuthorityEntry } from "../src/kernel/types.js";
import { PAY, payEntry, paymentType } from "./payment-type.helper.js";
import {
  approvedMission,
  type DpopKeys,
  introspect,
  type Json,
  newKeys,
  type PayHarness,
  payAssembly,
  payServers,
  RS_A,
  RS_B,
  redeem,
  token,
} from "./registered-type-as.helper.js";

const TYPES = { [PAY]: paymentType() };
const at = (entry: Json) => entry as unknown as AuthorityEntry;

let h: PayHarness;

beforeAll(async () => {
  h = await payAssembly();
});

afterAll(async () => {
  for (const s of payServers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

/** A same-Mission Token Exchange of `subject` under `k`, naming `requested` where given. */
const exchange = (subject: string, k: DpopKeys, requested?: readonly Json[], extra: Record<string, string> = {}) =>
  token(
    h,
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: subject,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      ...(requested ? { authorization_details: JSON.stringify(requested) } : {}),
      ...extra,
    },
    k,
  );

describe("a resource server's reader still refuses an entry of a type only the authorization server registers (@spec mission-base#subset, resource-access#rs-enforcement, D1424)", () => {
  const payload = (entries: unknown[]) => ({
    iss: "https://as.example",
    sub: "alice",
    aud: RS_A,
    client_id: "pay-agent",
    jti: "j1",
    iat: Math.floor(Date.now() / 1000) - 5,
    exp: Math.floor(Date.now() / 1000) + 60,
    mission: { id: "m1", issuer: "https://as.example" },
    authorization_details: entries,
  });

  it("refuses a payment entry without the registrations, as every resource server's caller passes none, and reads it by its definition with them", () => {
    const entry = payEntry(RS_A, 25000);
    expect(() => parseCredentialAuthority([entry])).toThrow(CredentialAuthorityError);
    expect(() => parseCredentialAuthority([entry])).toThrow(`authorization_details[0].type ${JSON.stringify(PAY)} is not understood`);
    expect(() => readMissionAccessProfile("at+jwt", payload([entry]), Math.floor(Date.now() / 1000))).toThrow(
      `token authorization_details: authorization_details[0].type ${JSON.stringify(PAY)} is not understood`,
    );
    expect(parseCredentialAuthority([entry], TYPES)).toEqual([entry]);
    const read = readMissionAccessProfile("at+jwt", payload([entry]), Math.floor(Date.now() / 1000), TYPES);
    expect(read.credentialAuthority).toEqual([]);
    expect(read.registeredAuthority).toEqual([entry]);
  });

  it("refuses, with the registrations, an entry that fails its type's definition, and refuses the whole credential", () => {
    const extra = payEntry(RS_A, 25000, { note: "x" });
    expect(() => parseCredentialAuthority([extra], TYPES)).toThrow(
      `authorization_details[0] fails the definition of its type: note is not a member of ${PAY}`,
    );
    const fraction = payEntry(RS_A, 25000.5);
    expect(() => parseCredentialAuthority([payEntry(RS_A, 1), fraction], TYPES)).toThrow(
      "authorization_details[1] fails the definition of its type: max_minor must be a positive safe integer",
    );
  });

  it("reads a presented exchange subject's payment entry only with the registrations, and only where it meets its definition", () => {
    const entry = payEntry(RS_A, 25000);
    expect(presentedTokenAuthority({ authorization_details: [entry] })).toBeUndefined();
    expect(presentedTokenAuthority({ authorization_details: [entry] }, TYPES)).toEqual([entry]);
    expect(presentedTokenAuthority({ authorization_details: [payEntry(RS_A, 25000, { resource: RS_A })] }, TYPES)).toBeUndefined();
  });
});

describe("an entry of a registered type applies to an audience only where its locations name it (@spec mission-base#subset condition 3, D1424)", () => {
  it("matches an audience by the entry's locations, compared as strings, and only for a registered type", () => {
    const entry = payEntry(RS_A, 25000);
    expect(entryOverlapsResource(entry as never, RS_A, TYPES)).toBe(true);
    expect(entryOverlapsResource(entry as never, RS_B, TYPES)).toBe(false);
    // Strings: no prefix, case or trailing-slash equivalence.
    expect(entryOverlapsResource(entry as never, "https://pay-a.example/", TYPES)).toBe(false);
    expect(entryOverlapsResource(entry as never, `${RS_A}/`, TYPES)).toBe(false);
    expect(entryOverlapsResource(entry as never, RS_A.toUpperCase(), TYPES)).toBe(false);
    // Unregistered, the entry has no `resource`, so it serves no audience.
    expect(entryOverlapsResource(entry as never, RS_A)).toBe(false);
    const mapping = { audiences: { [RS_A]: { version: "1", mission_aware: true }, [RS_B]: { version: "1", mission_aware: true } } } as never;
    expect(mappedAudiences(mapping, at(entry), TYPES)).toEqual([RS_A]);
    expect(mappedAudiences(mapping, at({ ...entry, locations: [RS_B, RS_A] }), TYPES)).toEqual([RS_A, RS_B]);
    expect(mappedAudiences(mapping, at(entry))).toEqual([]);
  });

  it("keeps, of a derived entry's inherited audiences, only those its own locations name", () => {
    const both = at({ ...payEntry(RS_A, 50000), locations: [RS_A, RS_B] });
    const references = audienceReferences([both], [[RS_A, RS_B]]);
    expect(derivedAudiences(both, references, TYPES)).toEqual([RS_A, RS_B]);
    // A narrower entry at one location would inherit only that location's audience; with no
    // comparison, the type admits only the equal entry, so the narrower one inherits none.
    expect(derivedAudiences(at(payEntry(RS_A, 50000)), references, TYPES)).toEqual([]);
  });

  it("applies an entry of a registered type without locations only where its type keys it by resource, to the audience its resource names exactly: not under a prefix it names, nor to a base above it, and nowhere for a type that does not (Stage 3 W1a review)", () => {
    const voucher = "https://x.example/types/voucher";
    const plain = { metadata: { description: "admits any entry" }, validate: () => undefined };
    const keyed = { ...TYPES, [voucher]: { ...plain, resourceKeyed: true } };
    const unkeyed = { ...TYPES, [voucher]: plain };
    const base = "https://pay-a.example/";
    const mapping = { audiences: { [RS_A]: { version: "1", mission_aware: true }, [base]: { version: "1", mission_aware: true } } } as never;
    for (const [entry, own, other] of [
      [{ type: voucher, resource: RS_A, actions: ["pay"] }, RS_A, base],
      [{ type: voucher, resource: base, resource_match: "prefix", actions: ["pay"] }, base, RS_A],
    ] as const) {
      const references = audienceReferences([at(entry)], [[RS_A, base]]);
      expect(entryOverlapsResource(entry as never, own, keyed as never), `${entry.resource} at ${own}`).toBe(true);
      expect(entryOverlapsResource(entry as never, other, keyed as never), `${entry.resource} at ${other}`).toBe(false);
      expect(mappedAudiences(mapping, at(entry), keyed as never), entry.resource).toEqual([own]);
      expect(derivedAudiences(at(entry), references, keyed as never), entry.resource).toEqual([own]);
      for (const served of [own, other]) expect(entryOverlapsResource(entry as never, served, unkeyed as never), `unkeyed ${entry.resource} at ${served}`).toBe(false);
      expect(mappedAudiences(mapping, at(entry), unkeyed as never), `unkeyed ${entry.resource}`).toEqual([]);
      expect(derivedAudiences(at(entry), references, unkeyed as never), `unkeyed ${entry.resource}`).toEqual([]);
    }
  });
});

describe("the base flow reads a payment entry keyed by locations (@spec mission-base#subset, mission-base#token-response, mission-base#introspection, mission-base#exchange, D1424)", () => {
  it("approves and issues the entry as approved, in the token response and the access token, with no scope member", async () => {
    const entry = payEntry(RS_A, 50000);
    const { code, missionId } = await approvedMission(h, [entry]);
    expect(h.as.kernel.get(missionId)?.authority_set).toEqual([entry]);
    expect(h.as.kernel.get(missionId)?.approved_audiences).toEqual([[RS_A]]);
    const k = await newKeys();
    const issued = await redeem(h, code, k);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    expect(issued.body.authorization_details).toEqual([entry]);
    expect(issued.body).not.toHaveProperty("scope");
    const claims = decodeJwt(String(issued.body.access_token));
    expect(claims.aud).toBe(RS_A);
    expect(claims.authorization_details).toEqual([entry]);
    expect(claims).not.toHaveProperty("scope");
  });

  it("refreshes the access token with the entry as approved, and with no scope member", async () => {
    const entry = payEntry(RS_A, 50000);
    const { code } = await approvedMission(h, [entry]);
    const k = await newKeys();
    const issued = await redeem(h, code, k);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const refreshed = await token(h, { grant_type: "refresh_token", refresh_token: String(issued.body.refresh_token), resource: RS_A }, k);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(refreshed.body.authorization_details).toEqual([entry]);
    expect(refreshed.body).not.toHaveProperty("scope");
    // @spec mission-base#token-response (RC5): the committed Mission members, unchanged.
    expect(issued.body.mission_id).toEqual(expect.stringMatching(/^msn_/));
    expect(Date.parse(String(issued.body.mission_expires_at))).toBeGreaterThan(Date.now());
    expect(refreshed.body.mission_id).toBe(issued.body.mission_id);
    expect(refreshed.body.mission_expires_at).toBe(issued.body.mission_expires_at);
    expect(decodeJwt(String(refreshed.body.access_token)).authorization_details).toEqual([entry]);
    const named = await token(
      h,
      { grant_type: "refresh_token", refresh_token: String(refreshed.body.refresh_token), resource: RS_A, authorization_details: JSON.stringify([entry]) },
      k,
    );
    expect(named.status, JSON.stringify(named.body)).toBe(200);
    expect(named.body.authorization_details).toEqual([entry]);
  });

  it("introspects the access token with the entry disclosed to its audience, and with no scope member", async () => {
    const entry = payEntry(RS_A, 50000);
    const { code } = await approvedMission(h, [entry]);
    const issued = await redeem(h, code, await newKeys());
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const body = await introspect(h, String(issued.body.access_token));
    expect(body.active).toBe(true);
    expect(body.authorization_details).toEqual([entry]);
    expect(body).not.toHaveProperty("scope");
  });

  it("exchanges the access token for the entry unnarrowed, by its definition, with no scope member, whether or not the request names it", async () => {
    const entry = payEntry(RS_A, 50000);
    const { code } = await approvedMission(h, [entry]);
    const k = await newKeys();
    const issued = await redeem(h, code, k);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    for (const requested of [undefined, [entry]]) {
      const exchanged = await exchange(String(issued.body.access_token), k, requested);
      expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
      expect(exchanged.body.authorization_details).toEqual([entry]);
      expect(exchanged.body).not.toHaveProperty("scope");
      expect(exchanged.body).not.toHaveProperty("refresh_token");
      const claims = decodeJwt(String(exchanged.body.access_token));
      expect(claims.authorization_details).toEqual([entry]);
      expect(claims).not.toHaveProperty("scope");
      const body = await introspect(h, String(exchanged.body.access_token));
      expect(body.active).toBe(true);
      expect(body.authorization_details).toEqual([entry]);
      expect(body).not.toHaveProperty("scope");
    }
  });

  it("refreshes for an audience only the entries its locations name: a refresh naming an entry at the other audience is refused invalid_target, and the entry at both is refreshed", async () => {
    const both = { ...payEntry(RS_A, 50000), locations: [RS_A, RS_B] };
    const one = payEntry(RS_A, 25000);
    const { code, missionId } = await approvedMission(h, [both, one], RS_B);
    expect(h.as.kernel.get(missionId)?.approved_audiences).toEqual([[RS_A, RS_B], [RS_A]]);
    const k = await newKeys();
    const issued = await redeem(h, code, k, RS_B);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    expect(issued.body.authorization_details).toEqual([both]);
    const refused = await token(
      h,
      { grant_type: "refresh_token", refresh_token: String(issued.body.refresh_token), resource: RS_B, authorization_details: JSON.stringify([one]) },
      k,
    );
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_target");
    expect(refused.body.error_description).toBe(`audience ${RS_B} is not an original approved audience of the requested entry for locations ["${RS_A}"]`);
    expect(refused.body).not.toHaveProperty("access_token");
    const refreshed = await token(h, { grant_type: "refresh_token", refresh_token: String(issued.body.refresh_token), resource: RS_B }, k);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(refreshed.body.authorization_details).toEqual([both]);
    expect(decodeJwt(String(refreshed.body.access_token)).aud).toBe(RS_B);
  });

  it("issues an entry at both audiences for each of them, and refuses a token for an audience the entry's locations do not name", async () => {
    const both = { ...payEntry(RS_A, 50000), locations: [RS_A, RS_B] };
    const { code, missionId } = await approvedMission(h, [both], RS_B);
    expect(h.as.kernel.get(missionId)?.approved_audiences).toEqual([[RS_A, RS_B]]);
    const k = await newKeys();
    const issued = await redeem(h, code, k, RS_B);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    expect(decodeJwt(String(issued.body.access_token)).aud).toBe(RS_B);
    expect(issued.body.authorization_details).toEqual([both]);

    const one = payEntry(RS_A, 50000);
    const single = await approvedMission(h, [one]);
    const exchanged = await exchange(String((await redeem(h, single.code, k)).body.access_token), k, undefined, { resource: RS_B });
    expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(400);
    expect(exchanged.body.error).toBe("invalid_target");
    expect(exchanged.body.error_description).toBe(
      `audience ${RS_B} is not an original approved audience of any entry the token would carry`,
    );
  });
});
