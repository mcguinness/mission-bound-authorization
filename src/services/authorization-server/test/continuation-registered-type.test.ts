/**
 * @spec id-continuation-assertion, mission-base#subset condition 3,
 * containment#containment (Stage 4 W4-1, D1494): the continuation exchange's
 * authority readers. ICA -02 5.5.3 rule 7 refuses a requested resource no
 * entry authorizes and narrows the grant to the entries for the requested
 * resources; an entry of a deployment-defined type is for a resource only
 * where its registration places it, and an entry containment removed is for
 * none.
 *
 * Also witnessed (Stage 4 W4-1 item 3): the origin projects no entry of a
 * deployment-defined type to a Resource AS. Audience projection counts as
 * narrowing (mission#transformation-capabilities), which this server
 * declares only for `mission_resource_access`, so such an entry is never
 * carried, whatever its `resource` or `locations` name; a Mission with no
 * other authority for the Resource AS is refused before anything is counted.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE, DERIVATION_POLICY, TOPOLOGY } from "@mission/demo-data";
import { ResourceAuthorizationServer } from "@mission/ras";
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import {
  buildAuthorizationServer,
  type BuiltAs,
  ID_JAG_TOKEN_TYPE,
  IDENTITY_CONTINUATION_JWT_TYP,
  IDENTITY_CONTINUATION_TOKEN_TYPE,
  validateMissionIntent,
} from "../src/index.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

type Json = Record<string, unknown>;
type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };

const CAI = "https://cai.example";
const RAS_AUD = TOPOLOGY.issuers.ras;
/** Two resources the Resource AS serves, each in the default derivation ceiling. */
const PAYMENTS = CANONICAL_RESOURCE;
const LEDGER = TOPOLOGY.resources.saas;
const READ_PAYMENTS: Json = { type: "mission_resource_access", resource: PAYMENTS, actions: ["payments:invoice.read"] };
const READ_LEDGER: Json = { type: "mission_resource_access", resource: LEDGER, actions: ["ledger:vendor.read"] };

const VOUCHER = "https://x.example/types/voucher";
/** A deployment-defined type whose definition admits any entry. It defines no applicability by `resource`. */
const voucher = { metadata: { description: "A voucher (W4-1 test type) whose definition admits any entry" }, validate: () => undefined };
const KEYED = "https://x.example/types/keyed-voucher";
/** The same, keyed by `resource`: an entry without `locations` applies to the audience its `resource` names. */
const keyed = { ...voucher, resourceKeyed: true };

/** Names the ledger resource, but its type is not keyed by `resource`: it applies nowhere. */
const VOUCHER_LEDGER: Json = { type: VOUCHER, resource: LEDGER, actions: ["pay"] };
/** Names the payments resource, its type not keyed by `resource`: it applies nowhere. */
const VOUCHER_PAYMENTS: Json = { type: VOUCHER, resource: PAYMENTS, actions: ["pay"] };
/** Keyed by `resource`, naming the ledger resource: it applies there. */
const KEYED_LEDGER: Json = { type: KEYED, resource: LEDGER, actions: ["pay"] };
/** Placed at the ledger resource by `locations`, carrying no `resource`. */
const LOCATED_LEDGER: Json = { type: VOUCHER, locations: [LEDGER], actions: ["pay"] };
const REGISTERED = [VOUCHER_LEDGER, VOUCHER_PAYMENTS, KEYED_LEDGER, LOCATED_LEDGER];

let server: Server;
let issuer: string;
let as: BuiltAs;
let clientKey: CryptoKey;
let caiKeys: Keys;
let agentKeys: Keys;
let agentJkt: string;
let ras: ResourceAuthorizationServer;

/**
 * An approved Mission holding `entries`, with the continuation handle its
 * approval rooted, and its Authority Set as approved: the source's ceiling
 * adds `constraints` to the ledger read and the trusted catalog adds
 * `capability_sources` to the payments read; a registered entry is recorded
 * as proposed.
 */
function lineage(eventId: string, entries: readonly Json[]): { missionId: string; handle: string; approved: Json[] } {
  const mission = as.kernel.approve({
    intent: validateMissionIntent(
      JSON.stringify({ goal: "Continue across a hop", target_resources: [PAYMENTS, LEDGER], expires_at: FIXTURE_EXPIRES_AT }),
    ),
    proposedAuthority: entries as never,
    subject: { iss: issuer, sub: "alice" },
    approver: { iss: issuer, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: eventId,
  });
  const approved = mission.authority_set as unknown as Json[];
  expect(approved.map((e) => [e.type, e.resource])).toEqual(entries.map((e) => [e.type, e.resource]));
  for (const [i, e] of entries.entries()) if (e.type !== "mission_resource_access") expect(approved[i]).toEqual(e);
  return { missionId: mission.id, handle: as.continuationStore.handlesForMission(mission.id)[0] as string, approved };
}

async function mintICA(handle: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ identity_continuation_handle: handle, cnf: { jkt: agentJkt }, act: { iss: issuer, sub: "ap-agent" } })
    .setProtectedHeader({ alg: "ES256", kid: "cai-key", typ: IDENTITY_CONTINUATION_JWT_TYP })
    .setIssuer(CAI)
    .setAudience(issuer)
    .setIssuedAt(now)
    .setExpirationTime(now + 120)
    .setJti(crypto.randomUUID())
    .sign(caiKeys.privateKey);
}

async function dpopProof(nonce?: string): Promise<string> {
  return new SignJWT({ htu: `${issuer}/token`, htm: "POST", ...(nonce ? { nonce } : {}) })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(agentKeys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(agentKeys.privateKey);
}

/** The continuation exchange for `handle`, naming each of `resources`. */
async function exchange(handle: string, resources: readonly string[]): Promise<{ status: number; body: Json }> {
  const send = async (nonce?: string) => {
    const assertion = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setAudience(issuer)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(clientKey);
    const body = new URLSearchParams({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: ID_JAG_TOKEN_TYPE,
      subject_token: await mintICA(handle),
      subject_token_type: IDENTITY_CONTINUATION_TOKEN_TYPE,
      audience: RAS_AUD,
      client_assertion: assertion,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    });
    for (const r of resources) body.append("resource", r);
    return fetch(`${issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(nonce) },
      body: body.toString(),
    });
  };
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Json };
}

const counted = (missionId: string) => as.kernel.get(missionId)?.derivation_count;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  caiKeys = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  agentKeys = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  agentJkt = await calculateJwkThumbprint(await exportJWK(agentKeys.publicKey));
  const ceiling = [...DERIVATION_POLICY.ceiling, ...REGISTERED];
  as = await buildAuthorizationServer({
    issuer,
    additionalAuthorizationDetailsTypes: { [VOUCHER]: voucher, [KEYED]: keyed } as never,
    derivationPolicy: { ...DERIVATION_POLICY, ceiling } as never,
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, ceiling: [...e.ceiling, ...REGISTERED] } : e)),
    } as never,
    continuationAssertionIssuers: [
      { iss: CAI, jwks: { keys: [{ ...(await exportJWK(caiKeys.publicKey)), kid: "cai-key", alg: "ES256", use: "sig" }] } as never, attestsFor: [issuer, RAS_AUD] },
    ],
    resourceToAs: (r: string) => (r === PAYMENTS || r === LEDGER ? RAS_AUD : issuer),
    crossDomainClients: [...TOPOLOGY.crossDomainClients],
  });
  server.on("request", as.provider.callback());
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  const jwks = (await (await fetch(`${issuer}/jwks`)).json()) as { keys: JWK[] };
  const rasKeys = await generateKeyPair("ES256", { extractable: true });
  ras = new ResourceAuthorizationServer({
    authorizeRelease: (iss, id) => as.kernel.gateActive(id).issuer === iss,
    localCeiling: DERIVATION_POLICY.ceiling,
    localPolicyVersion: DERIVATION_POLICY.policy_version,
    issuer: RAS_AUD,
    trustedIssuers: { [issuer]: { keys: jwks.keys } },
    signKey: rasKeys.privateKey,
    signKid: "ras-token",
    registeredClients: { [agentJkt]: TOPOLOGY.rasLocalClientId },
    mapping: { id: "unused", version: "v1", entries: [] },
    entitlement: { resolve: async () => ({ entitled: true, observed_at: new Date().toISOString() }) },
    entitlementStalenessBoundSeconds: 86_400,
    // The ledger read carries the constraints key the source's ceiling adds.
    resourceConstraintsSupported: { [LEDGER]: ["vendors"] },
  });
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  ras?.close();
  controlledClock.restore();
});

/** The grant's `authorization_details`, after checking it was signed by this AS for the Resource AS. */
function grantAuthority(body: Json): Json[] {
  const grant = body.access_token as string;
  expect(decodeProtectedHeader(grant).typ).toBe("oauth-id-jag+jwt");
  const claims = decodeJwt(grant);
  expect([claims.iss, claims.aud]).toEqual([issuer, RAS_AUD]);
  return claims.authorization_details as Json[];
}

describe("the continuation exchange reads a deployment-defined entry by its registration (@spec id-continuation-assertion, mission-base#subset condition 3, Stage 4 W4-1)", () => {
  it("narrows the grant for a requested resource to the entries the registrations place there: an entry naming it whose type is not keyed by resource is not carried, and the grant redeems", async () => {
    const { missionId, handle, approved } = lineage("apev-w4-1-filter", [READ_LEDGER, VOUCHER_LEDGER]);
    const res = await exchange(handle, [LEDGER]);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(grantAuthority(res.body)).toEqual([approved[0]]);
    expect(counted(missionId)).toBe(1);
    const local = decodeJwt((await ras.redeem(res.body.access_token as string, agentJkt)).access_token);
    expect(local.authorization_details).toEqual([approved[0]]);
  });

  it("refuses invalid_target, counting nothing, a requested resource only an entry its registration does not place there names", async () => {
    const { missionId, handle } = lineage("apev-w4-1-precheck", [READ_LEDGER, VOUCHER_PAYMENTS]);
    const hops = as.continuationStore.handlesForMission(missionId).length;
    const res = await exchange(handle, [LEDGER, PAYMENTS]);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body).toEqual({ error: "invalid_target", error_description: "requested resource is not authorized by the Mission" });
    expect(counted(missionId)).toBe(0);
    expect(as.continuationStore.handlesForMission(missionId)).toHaveLength(hops);
  });

  it("admits a requested resource where the registration places an entry, though the grant cannot convey that entry: the grant carries only the other requested resource's entry (recorded for the owner, Stage 4 W4-1)", async () => {
    // Membership is judged over the entries this delegate may carry; what the
    // grant may convey is narrower, since narrowing is declared only for
    // mission_resource_access.
    const { missionId, handle, approved } = lineage("apev-w4-1-placed", [READ_PAYMENTS, KEYED_LEDGER]);
    const res = await exchange(handle, [PAYMENTS, LEDGER]);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(grantAuthority(res.body)).toEqual([approved[0]]);
    expect(counted(missionId)).toBe(1);
  });
});

describe("the continuation exchange reads the effective Authority Set (@spec id-continuation-assertion, containment#containment, Stage 4 W4-1)", () => {
  it("refuses invalid_target, counting nothing, a requested resource whose only entry containment removed, and grants the entry that remains", async () => {
    const { missionId, handle, approved } = lineage("apev-w4-1-contained", [READ_PAYMENTS, READ_LEDGER]);
    as.kernel.contain(missionId, {
      event: { type: "anomaly.detected", source: "svc:soc", observed_at: new Date().toISOString(), event_id: "evt-w4-1-contained" },
      remove: [{ resource: LEDGER }],
    });
    const refused = await exchange(handle, [LEDGER]);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body).toEqual({ error: "invalid_target", error_description: "requested resource is not authorized by the Mission" });
    expect(counted(missionId)).toBe(0);
    const granted = await exchange(handle, []);
    expect(granted.status, JSON.stringify(granted.body)).toBe(200);
    expect(grantAuthority(granted.body)).toEqual([approved[0]]);
  });
});

describe("the origin projects no entry of a deployment-defined type to a Resource AS (@spec mission#transformation-capabilities, resource-access#qualified-narrowing, Stage 4 W4-1 item 3)", () => {
  it("carries none, whatever its resource or locations name, so the grant redeems; and refuses invalid_target, counting nothing, a Mission whose only authority for the Resource AS is such an entry", async () => {
    for (const [label, entries, resources] of [
      ["not keyed by resource, naming a served resource, no resource requested", [READ_LEDGER, VOUCHER_LEDGER], []],
      ["keyed by resource, at the resource requested", [READ_LEDGER, KEYED_LEDGER], [LEDGER]],
      ["placed by locations at a served resource", [READ_LEDGER, LOCATED_LEDGER], []],
    ] as const) {
      const { missionId, handle, approved } = lineage(`apev-w4-1-projected-${label}`, entries);
      const res = await exchange(handle, resources);
      expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(200);
      expect(grantAuthority(res.body), label).toEqual([approved[0]]);
      expect(counted(missionId), label).toBe(1);
      const local = decodeJwt((await ras.redeem(res.body.access_token as string, agentJkt)).access_token);
      expect(local.authorization_details, label).toEqual([approved[0]]);
    }
    const { missionId, handle } = lineage("apev-w4-1-registered-only", [KEYED_LEDGER]);
    const hops = as.continuationStore.handlesForMission(missionId).length;
    const res = await exchange(handle, [LEDGER]);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body).toEqual({ error: "invalid_target", error_description: "no audience-scoped authority remains that this grant may convey" });
    expect(counted(missionId)).toBe(0);
    expect(as.continuationStore.handlesForMission(missionId)).toHaveLength(hops);
  });
});
