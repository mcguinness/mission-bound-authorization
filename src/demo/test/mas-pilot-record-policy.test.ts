/**
 * @spec mission-base#management, status#mission-status-authentication,
 * authority-server#join-disclosure (W2 route retirement slice 4b, D1441 B and
 * C, D1447): the MAS pilot's MAS under the record policy it adopts whole.
 * Each row of its migration matrix (docs/record-policy-migration.md) is
 * asserted here against the MAS as the pilot builds it: the PDP's
 * registration lists `client_credentials` and its record grant is
 * `mission:read` for its enforcement scope, so it reads by the signed GET with
 * the disclosure its enrollment and privileges give and nothing more; the
 * operator console revokes by the record operator's `DELETE`, then reads
 * evidence as `ap-agent`.
 */
import { createServer, type Server } from "node:http";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { privateKeyJwtClient, type StatusClientCredential, selectStatusTransport } from "@mission/pdp";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { lifecycleClientAssertion, newLifecycleRequest, transmitLifecycle } from "../src/lifecycle-client.js";
import { loadMasPilotConfig, type MasPilotConfig, relocateMissionIssuer } from "../src/mas-pilot/config.js";
import { buildPilotMas, newStatusClientKey, parseStatusClients, type PilotMas, RECORD_OPERATOR_ID } from "../src/mas-pilot/mas-as.js";
import { type ConsoleRoutes, DEFAULT_ACTIONS, masConsoleRoutes } from "../src/mas-pilot/operator-console.js";
import { PDP_ENFORCEMENT_SCOPE } from "../src/mas-pilot/separated.js";
import { clientAssertionSigner } from "../src/oauth-client.js";
import { freshMissionNonce, operatorBasic, recordReadToken } from "../src/revocation-evidence.js";

const PORT = 14980;
const MAS_URL = `http://127.0.0.1:${PORT}`;
const RECORDS = `${MAS_URL}/missions`;
const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const SIGNED = "application/mission-status-response+jwt";
/** The controlled clock every component in this file reads (D1091). */
const CLOCK_MS = Date.parse("2026-11-02T12:00:00Z");
const EXPIRES_AT = new Date(CLOCK_MS + 30 * 86_400_000).toISOString();
/** A registered Status client the MAS enrolls for nothing and grants no disclosure, with a record grant. */
const READER = "mas-pilot-status-reader";
/** A registered Status client whose registration lists no `client_credentials` and holds no record grant. */
const UNGRANTED = "mas-pilot-status-only";
const OPERATOR_SECRET = `record-operator-${crypto.randomUUID()}`;

/** The pilot configuration with its MAS, and the Mission issuer, at this file's port. */
function pilotConfig(): MasPilotConfig {
  const loaded = loadMasPilotConfig();
  return relocateMissionIssuer({ ...loaded, separated_mas: { ...loaded.separated_mas, host: "127.0.0.1", port: PORT } }, MAS_URL);
}

describe("the MAS pilot's MAS under its record policy (@spec mission-base#management, status#mission-status-authentication, W2 route retirement slice 4b, D1441 B, D1447)", () => {
  let mas: PilotMas;
  let server: Server;
  let consoleRoutes: ConsoleRoutes;
  let pdpClientId: string;
  let pdp: StatusClientCredential;
  let reader: StatusClientCredential;
  let ungranted: StatusClientCredential;

  const credential = async (clientId: string, jwk: JWK): Promise<StatusClientCredential> =>
    privateKeyJwtClient({ clientId, issuer: MAS_URL, privateKey: (await importJWK(jwk, "ES256")) as CryptoKey, kid: jwk.kid as string });

  const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;
  beforeAll(async () => {
    // Legacy mode (#2095): the console's client reaches this MAS's issuer as a legacy deployment.
    process.env.MISSION_LEGACY_ISSUERS = MAS_URL;
    vi.useFakeTimers({ toFake: ["Date"], shouldAdvanceTime: true });
    vi.setSystemTime(CLOCK_MS);
    const config = pilotConfig();
    pdpClientId = config.separated_mas.pdp_client_id;
    const pdpKey = await newStatusClientKey(pdpClientId, { disclose: ["provenance"], recordRead: { audiences: [PDP_ENFORCEMENT_SCOPE] } });
    const readerKey = await newStatusClientKey(READER, { recordRead: { audiences: [PDP_ENFORCEMENT_SCOPE] } });
    const ungrantedKey = await newStatusClientKey(UNGRANTED, { disclose: ["provenance"] });
    mas = await buildPilotMas(config, {
      statusClients: [pdpKey.registration, readerKey.registration, ungrantedKey.registration],
      recordOperatorSecret: OPERATOR_SECRET,
    });
    server = createServer(mas.built.provider.callback());
    await new Promise<void>((resolve) => server.listen(PORT, "127.0.0.1", resolve));
    consoleRoutes = masConsoleRoutes(mas, { allowLoopbackHttp: true });
    pdp = await credential(pdpClientId, pdpKey.privateJwk);
    reader = await credential(READER, readerKey.privateJwk);
    ungranted = await credential(UNGRANTED, ungrantedKey.privateJwk);
  });
  afterAll(async () => {
    if (server) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    mas?.built.kernel.close();
    vi.useRealTimers();
    if (previousLegacyIssuers === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
    else process.env.MISSION_LEGACY_ISSUERS = previousLegacyIssuers;
  });

  /** A Mission approved through the console's MAS half: ap-agent's PAR, the approval, the token request. */
  const approve = async (): Promise<string> => {
    const res = await consoleRoutes("POST", "/missions", {});
    expect(res?.status).toBe(201);
    const id = res?.body.mission_id;
    if (typeof id !== "string") throw new Error("the console names the approved Mission");
    return id;
  };
  const clientCredentials = async (assertion: string, resource: string, scope = "mission:read") => {
    const res = await fetch(`${MAS_URL}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", resource, scope, client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE }),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  const tokenFor = async (client: StatusClientCredential): Promise<string> => {
    const granted = await clientCredentials(await client.assertion(), RECORDS);
    expect(granted.status, JSON.stringify(granted.body)).toBe(200);
    return String(granted.body.access_token);
  };
  /** The signed GET with `token`, for `audience` where one is named, under a fresh nonce. */
  const signedRead = async (token: string, id: string, audience?: string) => {
    const nonce = freshMissionNonce();
    const res = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, {
      headers: { authorization: `Bearer ${token}`, accept: SIGNED, "mission-nonce": nonce, ...(audience ? { "mission-audience": audience } : {}) },
    });
    const text = await res.text();
    return { status: res.status, text, nonce, payload: res.status === 200 ? decodeJwt(text) : undefined };
  };

  it("grants and registrations: the PDP's registration lists client_credentials, so it takes a bearer record endpoint token, mission:read only though it asks for mission:end too, and no refresh token; any other resource is refused invalid_target; a Status client whose registration lists no client_credentials and the Lifecycle client are refused the grant; ap-agent takes its token; the operator's credential obtains none", async () => {
    const granted = await clientCredentials(await pdp.assertion(), RECORDS, "mission:read mission:end");
    expect(granted).toMatchObject({ status: 200, body: { token_type: "Bearer", scope: "mission:read" } });
    expect(granted.body.refresh_token).toBeUndefined();
    expect(await clientCredentials(await pdp.assertion(), CANONICAL_RESOURCE)).toMatchObject({ status: 400, body: { error: "invalid_target" } });

    const notListed = { status: 400, body: { error: "invalid_request", error_description: "requested grant type is not allowed for this client" } };
    expect(await clientCredentials(await ungranted.assertion(), RECORDS)).toMatchObject(notListed);
    expect(await clientCredentials(await lifecycleClientAssertion(MAS_URL, mas.operator.lifecycle), RECORDS)).toMatchObject(notListed);

    const agent = await clientAssertionSigner(MAS_URL, mas.operator.agentClientJwk);
    expect(await clientCredentials(await agent(), RECORDS)).toMatchObject({ status: 200, body: { scope: "mission:read" } });

    const byOperator = await fetch(`${MAS_URL}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: operatorBasic(mas.operator.recordOperator) },
      body: new URLSearchParams({ grant_type: "client_credentials", resource: RECORDS, scope: "mission:read" }),
    });
    expect(byOperator.status).toBe(401);
    expect(((await byOperator.json()) as { error?: string }).error).toBe("invalid_client");
    expect(mas.operator.recordOperator).toEqual({ id: RECORD_OPERATOR_ID, secret: OPERATOR_SECRET });
  });

  it("registrations are never widened: a record grant for a Status client whose registration lists no client_credentials refuses the MAS's start, and MAS_PILOT_STATUS_CLIENTS refuses any other grant type and a record grant without audiences", async () => {
    const key = await newStatusClientKey("mas-pilot-unlisted", { recordRead: { audiences: [PDP_ENFORCEMENT_SCOPE] } });
    const { grant_types: _listed, ...unlisted } = key.registration;
    await expect(buildPilotMas(pilotConfig(), { statusClients: [unlisted] })).rejects.toThrow(
      /requires its registration to list the client_credentials grant type/,
    );
    const jwks = key.registration.jwks;
    expect(() => parseStatusClients(JSON.stringify([{ client_id: "x", jwks, grant_types: ["authorization_code"] }]))).toThrow(
      "MAS_PILOT_STATUS_CLIENTS[0].grant_types may list only client_credentials",
    );
    expect(() => parseStatusClients(JSON.stringify([{ client_id: "x", jwks, record: { audiences: [] } }]))).toThrow(
      "MAS_PILOT_STATUS_CLIENTS[0].record must name its audiences, a non-empty array of strings",
    );
    expect(parseStatusClients(JSON.stringify([key.registration]))).toEqual([key.registration]);
  });

  it("Mission requests: a PAR carrying authorization_details without mission_expires_in is refused invalid_request, one without a Mission Intent still is, and the console's approval, which carries both, issues the Mission", async () => {
    const sign = await clientAssertionSigner(MAS_URL, mas.operator.agentClientJwk);
    const par = async (members: Record<string, string>) => {
      const res = await fetch(`${MAS_URL}/request`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: "ap-agent",
          response_type: "code",
          redirect_uri: "http://localhost:9999/cb",
          resource: CANONICAL_RESOURCE,
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
          authorization_details: JSON.stringify([
            { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: DEFAULT_ACTIONS, constraints: { vendors: ["acme"] } },
          ]),
          ...members,
          client_assertion: await sign(),
          client_assertion_type: CLIENT_ASSERTION_TYPE,
        }),
      });
      return { status: res.status, body: (await res.json()) as Record<string, unknown> };
    };
    const intent = JSON.stringify({ intent: { goal: "MAS pilot: read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: EXPIRES_AT } });
    expect(await par({ mission_intent: intent })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "a Mission request requires mission_expires_in" },
    });
    expect(await par({ mission_expires_in: "3600" })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "mission_expires_in requires a positive integer and a Mission Intent" },
    });
    expect(mas.built.kernel.get(await approve())?.state).toBe("active");
  });

  it("discovery: the metadata advertises the Mission Record endpoint, mission_status_supported, its signing algorithms and the Lifecycle endpoint, and no mission_status_endpoint, so the PDP's resolver selects the signed GET; mission_bound_authorization_supported is withdrawn and no Mission request member is advertised", async () => {
    const meta = (await (await fetch(`${MAS_URL}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    expect(meta.issuer).toBe(MAS_URL);
    expect(meta.mission_record_endpoint).toBe(RECORDS);
    expect(meta.mission_status_supported).toBe(true);
    expect(meta.mission_status_signing_alg_values_supported).toContain("ES256");
    expect(meta.mission_lifecycle_endpoint).toBe(`${MAS_URL}/mission/lifecycle`);
    for (const member of [
      "mission_status_endpoint",
      "mission_status_endpoint_auth_methods_supported",
      "mission_status_endpoint_auth_signing_alg_values_supported",
      "mission_bound_authorization_supported",
      "mission_supported",
      "mission_intent_supported",
      "mission_derivation_supported",
    ]) {
      expect(Object.hasOwn(meta, member), member).toBe(false);
    }
    expect(selectStatusTransport(meta, ["ES256"])).toEqual({ kind: "signed-get", recordEndpoint: RECORDS, tokenEndpoint: `${MAS_URL}/token` });
  });

  it("record and Status access: the PDP reads another client's Mission only as the signed representation, with join disclosure and provenance for its enforcement scope and neither without one; an unenrolled reader without the provenance privilege reads it with neither; an audience outside the grant, the JSON record, an unknown Mission and a DELETE are each refused; ap-agent reads its own Mission as JSON; neither the Status POST nor the development Lifecycle route is served", async () => {
    const id = await approve();
    const record = mas.built.kernel.get(id);
    const pdpToken = await tokenFor(pdp);

    const enrolled = await signedRead(pdpToken, id, PDP_ENFORCEMENT_SCOPE);
    expect(enrolled.status, enrolled.text).toBe(200);
    expect(enrolled.payload).toMatchObject({ iss: MAS_URL, sub: pdpClientId, aud: PDP_ENFORCEMENT_SCOPE, nonce: enrolled.nonce });
    expect(enrolled.payload?.mission).toMatchObject({
      id,
      state: "active",
      subject: { iss: record?.subject.iss, sub: record?.subject.sub },
      client_id: "ap-agent",
    });
    expect(typeof (enrolled.payload?.mission as { authority_hash?: unknown }).authority_hash).toBe("string");

    // No audience named: the caller is any other caller for join disclosure; provenance is its registration's privilege.
    const unscoped = await signedRead(pdpToken, id);
    expect(unscoped.status).toBe(200);
    expect(unscoped.payload).toMatchObject({ sub: pdpClientId, aud: pdpClientId });
    const unscopedMission = unscoped.payload?.mission as Record<string, unknown>;
    expect(Object.hasOwn(unscopedMission, "subject")).toBe(false);
    expect(Object.hasOwn(unscopedMission, "client_id")).toBe(false);
    expect(typeof unscopedMission.authority_hash).toBe("string");

    const byReader = await signedRead(await tokenFor(reader), id, PDP_ENFORCEMENT_SCOPE);
    expect(byReader.status).toBe(200);
    expect(byReader.payload).toMatchObject({ sub: READER, aud: PDP_ENFORCEMENT_SCOPE, mission: { id, state: "active" } });
    for (const member of ["subject", "client_id", "authority_hash"]) {
      expect(Object.hasOwn(byReader.payload?.mission as object, member), member).toBe(false);
    }

    expect((await signedRead(pdpToken, id, "https://elsewhere.example/mcp")).status).toBe(404);
    expect((await signedRead(pdpToken, "m-unknown")).status).toBe(404);
    const json = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, { headers: { authorization: `Bearer ${pdpToken}`, accept: "application/json" } });
    expect(json.status).toBe(404);
    const del = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization: `Bearer ${pdpToken}` } });
    expect(del.status).toBe(403);
    expect(del.headers.get("www-authenticate")).toMatch(/^Bearer error="insufficient_scope", scope="mission:end"/);
    expect(mas.built.kernel.get(id)?.state).toBe("active");

    const agent = await clientAssertionSigner(MAS_URL, mas.operator.agentClientJwk);
    const own = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, {
      headers: { authorization: `Bearer ${await recordReadToken(`${MAS_URL}/token`, RECORDS, agent)}`, accept: "application/json" },
    });
    expect(own.status).toBe(200);
    expect(await own.json()).toMatchObject({ id, state: "active" });

    // The PDP's Status POST, as the pilot's resolver sent it before slice 4: not served.
    const statusPost = await fetch(`${MAS_URL}/mission/status`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        mission_id: id,
        nonce: freshMissionNonce(),
        audience: PDP_ENFORCEMENT_SCOPE,
        client_assertion: await pdp.assertion(),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
      }),
    });
    expect(statusPost.status).toBe(404);
    // The development Lifecycle route, to the pilot's only service-token
    // principal (the approval service): not served under the record policy (D1468).
    const devRevoke = await fetch(`${MAS_URL}/missions/${encodeURIComponent(id)}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": mas.operator.approvalToken },
      body: JSON.stringify({ operation: "revoke", nonce: crypto.randomUUID() }),
    });
    expect(devRevoke.status).toBe(404);
    expect(await devRevoke.text()).toBe("Not Found");
    expect(mas.built.kernel.get(id)?.state).toBe("active");
  });

  it("revocation: the Lifecycle revoke is refused invalid_request and the operator's credential reads nothing; the console revokes by the operator's DELETE and confirms the ending with ap-agent's signed read; the PDP then reads it terminated revoked; containment stays at the Lifecycle endpoint", async () => {
    const contained = await approve();
    const contain = await consoleRoutes("POST", `/missions/${contained}/contain`, { actions: ["payments:vendor.read"] });
    expect(contain?.status, JSON.stringify(contain?.body)).toBe(200);
    expect(contain?.body).toMatchObject({ mission_id: contained, state: "active" });

    const id = await approve();
    const lifecycleRevoke = await transmitLifecycle(MAS_URL, mas.operator.lifecycle, newLifecycleRequest(id, { operation: "revoke" }), { allowLoopbackHttp: true });
    expect(lifecycleRevoke.status).toBe(400);
    expect(JSON.parse(lifecycleRevoke.text)).toMatchObject({ error: "invalid_request" });
    const operatorRead = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, {
      headers: { authorization: operatorBasic(mas.operator.recordOperator), accept: SIGNED, "mission-nonce": freshMissionNonce() },
    });
    expect(operatorRead.status).toBe(401);
    const unknown = await fetch(`${RECORDS}/m-unknown`, { method: "DELETE", headers: { authorization: operatorBasic(mas.operator.recordOperator) } });
    expect(unknown.status).toBe(404);
    expect(mas.built.kernel.get(id)?.state).toBe("active");

    const revoked = await consoleRoutes("POST", `/missions/${id}/revoke`, {});
    expect(revoked).toEqual({
      status: 200,
      body: {
        mission_id: id,
        delete_status: 204,
        evidence: "verified",
        ending: "confirmed",
        interpretation: "ending confirmed with signed evidence",
        state: "terminated",
        version: mas.built.kernel.get(id)?.version,
      },
    });
    expect(mas.built.kernel.get(id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });

    const after = await signedRead(await tokenFor(pdp), id, PDP_ENFORCEMENT_SCOPE);
    expect(after.status).toBe(200);
    expect(after.payload?.mission).toMatchObject({ id, state: "terminated", termination: { reason: "revoked" } });
  });

  it("the console built without the development allowance sends its contain request nowhere over http: the route fails, nothing is fetched, and the Mission is unchanged (D1470)", async () => {
    const id = await approve();
    const before = structuredClone(mas.built.kernel.get(id));
    const strict = masConsoleRoutes(mas);
    const spy = vi.spyOn(globalThis, "fetch");
    try {
      await expect(strict("POST", `/missions/${id}/contain`, { actions: ["payments:vendor.read"] })).rejects.toThrow(
        `${mas.issuer}'s metadata URL is not an https URL`,
      );
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
    expect(mas.built.kernel.get(id)).toEqual(before);
    // The same route with the allowance contains.
    const allowed = await consoleRoutes("POST", `/missions/${id}/contain`, { actions: ["payments:vendor.read"] });
    expect(allowed?.status, JSON.stringify(allowed?.body)).toBe(200);
    expect(mas.built.kernel.get(id)).not.toEqual(before);
  });

  it("a failed evidence read never reports the console's revocation as failed: with an evidence reader the token endpoint refuses, the console answers 200, ending confirmed, caller lacks evidence authorization, and the Mission is terminated revoked", async () => {
    const id = await approve();
    const { privateKey } = await generateKeyPair("ES256", { extractable: true });
    // The console's evidence reader signs with a key the MAS does not hold for ap-agent.
    const unknownReader = masConsoleRoutes({ ...mas, operator: { ...mas.operator, agentClientJwk: { ...(await exportJWK(privateKey)) } } }, { allowLoopbackHttp: true });
    expect(await unknownReader("POST", `/missions/${id}/revoke`, {})).toEqual({
      status: 200,
      body: {
        mission_id: id,
        delete_status: 204,
        evidence: "unauthorized",
        ending: "confirmed",
        interpretation: "ending confirmed, caller lacks evidence authorization",
      },
    });
    expect(mas.built.kernel.get(id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });
});
