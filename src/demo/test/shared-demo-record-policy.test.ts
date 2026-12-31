/**
 * @spec mission-base#management, status#conditional-revocation (W2 route
 * retirement slice 3, D1441 B and C): the shared demo composition under the
 * record policy it adopts whole. Each row of its migration matrix
 * (docs/record-policy-migration.md) is asserted here, and the exhibit's
 * revocation runs end to end: the record operator's DELETE, then evidence
 * read by `ap-agent`'s own endpoint token, interpreted by the D1441 C table.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, TOPOLOGY } from "@mission/demo-data";
import { Fga } from "@mission/pdp";
import { createRemoteJWKSet, exportJWK, generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it, type MockInstance, vi } from "vitest";
import { issueMissionToken } from "../src/approval-console.js";
import { protectedConsoleOperations } from "../src/console-operations.js";
import { discoverLifecycleEndpoint, lifecycleClientAssertion, requestLifecycle } from "../src/lifecycle-client.js";
import { clientAssertionSigner, type DpopKeys, dpopProofFor, type IssuedMission } from "../src/oauth-client.js";
import { freshMissionNonce, operatorBasic, recordReadToken, revokeWithEvidence, statusEvidenceKeys } from "../src/revocation-evidence.js";
import { composeStack, type DemoStack } from "../src/stack.js";

const PORT = 14973;
const ISSUER = `http://localhost:${PORT}`;
const RECORDS = `${ISSUER}/missions`;
const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const tempFile = (prefix: string, name: string): string => join(mkdtempSync(join(tmpdir(), prefix)), name);
/** The controlled clock every component in this file reads (D1091). */
const CLOCK_MS = Date.parse("2026-11-02T12:00:00Z");
const EXPIRES_AT = new Date(CLOCK_MS + 30 * 86_400_000).toISOString();

describe("the shared demo composition under its record policy (@spec mission-base#management, status#conditional-revocation, W2 route retirement slice 3, D1441 B and C)", () => {
  let fgaBootstrap: MockInstance;
  let stack: DemoStack;
  const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;
  beforeAll(async () => {
    // Legacy mode (#2095): this deployment's issuer is in the reference's default configuration.
    process.env.MISSION_LEGACY_ISSUERS = ISSUER;
    vi.useFakeTimers({ toFake: ["Date"], shouldAdvanceTime: true });
    vi.setSystemTime(CLOCK_MS);
    fgaBootstrap = vi.spyOn(Fga, "bootstrap").mockResolvedValue({
      fga: { checkWithContext: async () => true, checkStored: async () => true, client: { write: async () => ({}) }, modelId: "test" } as unknown as Fga,
      storeId: "test",
      modelId: "test",
    });
    stack = await composeStack({
      openfgaUrl: "http://unused.test",
      presharedKey: "unused",
      withAuthServer: true,
      asPort: PORT,
      claimsFile: tempFile("record-policy-claims-", "claims.sqlite"),
      writeReservationsFile: tempFile("record-policy-reservations-", "write-reservations.sqlite"),
      resourcePolicyStore: { bootstrap: "development" },
    });
  });
  afterAll(async () => {
    if (stack) {
      await stack.authServer?.closeAuthServer();
      await stack.reconciler.stop();
      await stack.decisionChannel.close();
      await stack.masGovernedChannel?.close();
      stack.pdpClaims.close();
      stack.writeReservations.close();
      stack.evidenceRetention.close();
      stack.payments.db.close();
      stack.kernel.db.close();
    }
    fgaBootstrap.mockRestore();
    vi.useRealTimers();
    if (previousLegacyIssuers === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
    else process.env.MISSION_LEGACY_ISSUERS = previousLegacyIssuers;
  });

  const authServer = () => {
    if (!stack.authServer) throw new Error("the stack runs the AS");
    return stack.authServer;
  };
  const operator = () => authServer().recordOperator;
  const lifecycleConsole = () => {
    const creds = authServer().lifecycleConsole;
    if (!creds) throw new Error("the shared composition registers the Lifecycle console");
    return creds;
  };
  const intent = () =>
    JSON.stringify({ intent: { goal: "Read approved Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: EXPIRES_AT } });
  const details = () => JSON.stringify([{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }]);
  const issue = (): Promise<IssuedMission> =>
    issueMissionToken(ISSUER, authServer().agentClientJwk, { missionIntent: intent(), authorizationDetails: details() }, authServer().approverConsole);
  const missionOf = (issued: IssuedMission): string => {
    const id = (issued.artifacts.token.response.mission as { id?: unknown } | undefined)?.id ?? issued.artifacts.token.response.mission_id;
    if (typeof id !== "string") throw new Error("the token response names the Mission");
    return id;
  };
  const readerToken = async (): Promise<string> => recordReadToken(`${ISSUER}/token`, RECORDS, await clientAssertionSigner(ISSUER, authServer().agentClientJwk));
  const evidenceAs = (token: () => Promise<string>) => ({
    token,
    issuer: ISSUER,
    reader: "ap-agent",
    keys: createRemoteJWKSet(new URL(`${ISSUER}/jwks`)),
  });
  /** `ap-agent`'s token request, authenticated and DPoP-bound to `keys` (retrying once with the server's nonce). */
  const token = async (params: Record<string, string>, keys: DpopKeys): Promise<{ status: number; body: Record<string, unknown> }> => {
    const endpoint = `${ISSUER}/token`;
    const assertion = await clientAssertionSigner(ISSUER, authServer().agentClientJwk);
    const send = async (nonce?: string) =>
      fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProofFor(keys, endpoint, "POST", nonce) },
        body: new URLSearchParams({ ...params, client_assertion: await assertion(), client_assertion_type: CLIENT_ASSERTION_TYPE }).toString(),
      });
    let res = await send();
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send(nonce);
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  const clientCredentials = async (assertion: string, resource: string, scope = "mission:read") => {
    const res = await fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", resource, scope, client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE }),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };

  it("grants and registrations: ap-agent's own registration lets it take a bearer record endpoint token with mission:read, a client credentials token for any other resource is refused invalid_target, the lifecycle console, whose registration lists no client_credentials, is refused the grant, and the operator's identifier and secret obtain no token", async () => {
    const sign = await clientAssertionSigner(ISSUER, authServer().agentClientJwk);
    const granted = await clientCredentials(await sign(), RECORDS);
    expect(granted.status).toBe(200);
    expect(granted.body).toMatchObject({ token_type: "Bearer", scope: "mission:read", expires_in: 300 });

    const elsewhere = await clientCredentials(await sign(), CANONICAL_RESOURCE);
    expect(elsewhere).toMatchObject({ status: 400, body: { error: "invalid_target" } });

    const consoleCreds = lifecycleConsole();
    const unregistered = await clientCredentials(await lifecycleClientAssertion(ISSUER, consoleCreds), RECORDS);
    // The provider's registration check: the server enables the grant, the registration does not list it.
    expect(unregistered).toMatchObject({ status: 400, body: { error: "invalid_request", error_description: "requested grant type is not allowed for this client" } });

    const op = operator();
    const byOperator = await fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: operatorBasic(op) },
      body: new URLSearchParams({ grant_type: "client_credentials", resource: RECORDS, scope: "mission:read" }),
    });
    expect(byOperator.status).toBe(401);
    expect(((await byOperator.json()) as { error?: string }).error).toBe("invalid_client");
  });

  it("discovery: the metadata advertises the Mission Record endpoint, mission_status_supported and the Lifecycle endpoint, and neither mission_bound_authorization_supported, mission_status_endpoint nor any Mission request member, the full assembly not being a verified configuration; the record endpoint's protected resource metadata is served", async () => {
    const meta = (await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    expect(meta.mission_record_endpoint).toBe(RECORDS);
    expect(meta.mission_status_supported).toBe(true);
    expect(meta.mission_lifecycle_endpoint).toBe(`${ISSUER}/mission/lifecycle`);
    for (const member of [
      "mission_bound_authorization_supported",
      "mission_status_endpoint",
      "mission_supported",
      "mission_derivation_supported",
      "mission_intent_supported",
      "mission_binding_profile_supported",
    ]) {
      expect(Object.hasOwn(meta, member), member).toBe(false);
    }
    const prm = await fetch(`${ISSUER}/.well-known/oauth-protected-resource/missions`);
    expect(prm.status).toBe(200);
    expect(((await prm.json()) as { resource?: string }).resource).toBe(RECORDS);
  });

  it("PAR: a Mission request carrying authorization_details without mission_expires_in is refused invalid_request, one without a Mission Intent still is, and the demo client's request, which carries both, is issued", async () => {
    const sign = await clientAssertionSigner(ISSUER, authServer().agentClientJwk);
    const par = async (members: Record<string, string>) => {
      const res = await fetch(`${ISSUER}/request`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: "ap-agent",
          response_type: "code",
          redirect_uri: "http://localhost:9999/cb",
          resource: CANONICAL_RESOURCE,
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
          authorization_details: details(),
          ...members,
          client_assertion: await sign(),
          client_assertion_type: CLIENT_ASSERTION_TYPE,
        }),
      });
      return { status: res.status, body: (await res.json()) as Record<string, unknown> };
    };
    expect(await par({ mission_intent: intent() })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "a Mission request requires mission_expires_in" },
    });
    // The Mission Intent requirement the policy leaves as it was: a lifetime without an Intent is refused.
    expect(await par({ mission_expires_in: "3600" })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "mission_expires_in requires a positive integer and a Mission Intent" },
    });
    const issued = await issue();
    expect(stack.kernel.get(missionOf(issued))?.state).toBe("active");
  });

  it("legacy routes and record access: the Status POST and the development Status GET are not served, the Lifecycle revoke is refused at the Lifecycle endpoint, and the development Lifecycle route is not served (D1468); suspend, resume and complete at the Lifecycle endpoint are served; ap-agent reads its Mission as JSON", async () => {
    const id = missionOf(await issue());
    // Served, the POST answers an unauthenticated request invalid_client, never 404.
    const statusPost = await fetch(`${ISSUER}/mission/status`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ mission_id: id, nonce: freshMissionNonce() }),
    });
    expect(statusPost.status).toBe(404);
    // The retired development status route is not served, whatever the
    // credential; the published development token (svc:console's) included.
    const devGet = await fetch(`${ISSUER}/missions/${encodeURIComponent(id)}/status?nonce=${freshMissionNonce()}`, { headers: { "x-service-token": DEV_SERVICE_TOKEN } });
    expect(devGet.status).toBe(404);

    const consoleCreds = lifecycleConsole();
    const revoke = await requestLifecycle(ISSUER, consoleCreds, { mission_id: id, operation: "revoke", nonce: crypto.randomUUID() }, { allowLoopbackHttp: true });
    expect(revoke.status).toBe(400);
    expect(JSON.parse(revoke.text)).toMatchObject({ error: "invalid_request" });
    const devRevoke = await fetch(`${ISSUER}/missions/${encodeURIComponent(id)}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify({ operation: "revoke", nonce: crypto.randomUUID() }),
    });
    // The record policy serves no development Lifecycle route (D1468).
    expect(devRevoke.status).toBe(404);
    expect(await devRevoke.text()).toBe("Not Found");
    expect(stack.kernel.get(id)?.state).toBe("active");
    const suspend = await requestLifecycle(ISSUER, consoleCreds, { mission_id: id, operation: "suspend", nonce: crypto.randomUUID() }, { allowLoopbackHttp: true });
    expect(suspend.status).toBe(200);
    expect(stack.kernel.get(id)?.state).toBe("suspended");
    const resume = await requestLifecycle(ISSUER, consoleCreds, { mission_id: id, operation: "resume", nonce: crypto.randomUUID() }, { allowLoopbackHttp: true });
    expect(resume.status).toBe(200);
    expect(stack.kernel.get(id)?.state).toBe("active");
    const json = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, { headers: { authorization: `Bearer ${await readerToken()}`, accept: "application/json" } });
    expect(json.status).toBe(200);
    expect(json.headers.get("content-type")).toContain("application/json");
    expect(await json.json()).toMatchObject({ id, state: "active" });
    const complete = await requestLifecycle(ISSUER, consoleCreds, { mission_id: id, operation: "complete", nonce: crypto.randomUUID() }, { allowLoopbackHttp: true });
    expect(complete.status).toBe(200);
    expect(stack.kernel.get(id)).toMatchObject({ state: "terminated", termination: { reason: "completed" } });
  });

  it("the published development token performs no Lifecycle operation: suspend, resume (on a Mission the Lifecycle console suspended), complete, contain and discharge at the development route, which the record policy does not serve, are each answered 404 Not Found with the Mission record unchanged, and at the Lifecycle endpoint the token is no client authentication, refused invalid_client (@spec status#mission-status-authentication, mission-base#management, D1466, D1468)", async () => {
    const id = missionOf(await issue());
    const suspended = missionOf(await issue());
    const consoleCreds = lifecycleConsole();
    const suspend = await requestLifecycle(ISSUER, consoleCreds, { mission_id: suspended, operation: "suspend", nonce: crypto.randomUUID() }, { allowLoopbackHttp: true });
    expect(suspend.status).toBe(200);
    const attempts: Array<[string, Record<string, unknown>]> = [
      [id, { operation: "suspend" }],
      [suspended, { operation: "resume" }],
      [id, { operation: "complete", reason: "work done" }],
      [
        id,
        {
          operation: "contain",
          event: { type: "tainted_read", source: "https://siem.example/detections", observed_at: new Date().toISOString(), event_id: "dev-token-contain" },
          remove: [{ resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }],
        },
      ],
      [id, { operation: "discharge", entry_digest: "entry", condition_digest: "condition", event_id: "dev-token-discharge", event_type: "approval" }],
    ];
    for (const [missionId, members] of attempts) {
      const before = structuredClone(stack.kernel.get(missionId));
      const res = await fetch(`${ISSUER}/missions/${encodeURIComponent(missionId)}/lifecycle`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
        body: JSON.stringify({ ...members, nonce: crypto.randomUUID() }),
      });
      expect(res.status, String(members.operation)).toBe(404);
      expect(await res.text()).toBe("Not Found");
      expect(stack.kernel.get(missionId), String(members.operation)).toEqual(before);
    }
    expect(stack.kernel.get(id)?.state).toBe("active");
    expect(stack.kernel.get(suspended)?.state).toBe("suspended");
    const before = structuredClone(stack.kernel.get(id));
    const advertised = await fetch(await discoverLifecycleEndpoint(ISSUER, { allowLoopbackHttp: true }), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", "x-service-token": DEV_SERVICE_TOKEN },
      body: new URLSearchParams({ mission_id: id, operation: "complete", nonce: crypto.randomUUID() }).toString(),
    });
    expect(advertised.status).toBe(400);
    expect(await advertised.json()).toMatchObject({ error: "invalid_client" });
    expect(stack.kernel.get(id)).toEqual(before);
  });

  it("the operator console sends each lifecycle operation to its protected surface: suspend, resume and complete to the Lifecycle endpoint under the lifecycle console's credential, verified by its signed response; revoke to the record operator's DELETE with signed evidence; a Mission the record operator does not own is refused at the DELETE and unchanged; an unknown Mission is refused by each surface (@spec mission-base#management, status#mission-lifecycle-endpoint, D1460 C-F1)", async () => {
    const op = stack.bff.sessions.create("olivia", ["operator"]);
    const run = (mission: string, operation: string) => stack.bff.lifecycle(op, mission, operation, op.csrf);
    const id = missionOf(await issue());
    expect(await run(id, "suspend")).toEqual({ id, operation: "suspend", ok: true, status: 200, state: "suspended", detail: "suspend confirmed; signed state suspended" });
    expect(stack.kernel.get(id)?.state).toBe("suspended");
    expect(await run(id, "resume")).toMatchObject({ id, operation: "resume", ok: true, status: 200, state: "active" });
    expect(stack.kernel.get(id)?.state).toBe("active");
    expect(await run(id, "complete")).toMatchObject({ id, operation: "complete", ok: true, status: 200, state: "terminated", reason: "completed" });
    expect(stack.kernel.get(id)).toMatchObject({ state: "terminated", termination: { reason: "completed" } });

    const revoked = missionOf(await issue());
    expect(await run(revoked, "revoke")).toEqual({
      id: revoked, operation: "revoke", ok: true, status: 204, state: "terminated", reason: "revoked", detail: "ending confirmed with signed evidence",
    });
    expect(stack.kernel.get(revoked)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });

    // Another client's Mission: the record operator's owners name ap-agent only.
    const foreign = stack.kernel.approve({
      intent: { goal: "Read approved Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: EXPIRES_AT },
      subject: { iss: ISSUER, sub: "alice" },
      approver: { iss: ISSUER, sub: "bob" },
      clientId: "subagent-invoice-extractor",
      approvalEventId: `apev_console_${crypto.randomUUID()}`,
    });
    expect(await run(foreign.id, "revoke")).toEqual({ id: foreign.id, operation: "revoke", ok: false, status: 404, detail: "revocation refused (404)" });
    expect(stack.kernel.get(foreign.id)?.state).toBe("active");

    const unknown = `msn_${crypto.randomUUID()}`;
    expect(await run(unknown, "revoke")).toMatchObject({ ok: false, status: 404 });
    for (const operation of ["suspend", "resume", "complete"]) {
      const refused = await run(unknown, operation);
      expect(refused, operation).toMatchObject({ id: unknown, operation, ok: false });
      expect(refused.status, operation).toBeGreaterThanOrEqual(400);
      expect(refused.state, operation).toBeUndefined();
    }
  });

  it("the operator console surfaces no signed state from a Lifecycle response or revocation evidence signed by an issuer key it does not trust: each operation still takes effect at its protected surface and reports that surface's success, and only state the trusted Status key signs is shown (@spec status#mission-status-response, mission-base#management, D1460 C-F1, D1460 item 2)", async () => {
    // The issuer's Status key signs every response here; the console under
    // test trusts another key identifier, so each response is signed by a
    // published issuer key outside its trusted set.
    const status = TOPOLOGY.keys.asStatus;
    const consoleTrusting = (kid: string) =>
      protectedConsoleOperations({
        issuer: ISSUER,
        recordOperator: operator(),
        lifecycleConsole: lifecycleConsole(),
        evidence: async () => ({ token: readerToken, issuer: ISSUER, reader: "ap-agent", keys: statusEvidenceKeys(ISSUER, { kid, algs: [status.alg], allowLoopbackHttp: true }) }),
        trustedKids: [kid],
        allowLoopbackHttp: true,
      });
    const untrusted = consoleTrusting(`${status.kid}-not-trusted`);
    const trusted = consoleTrusting(status.kid);

    const id = missionOf(await issue());
    const suspended = await untrusted.transition(id, "suspend");
    expect(suspended).toEqual({
      id, operation: "suspend", ok: true, status: 200,
      detail: "suspend answered 200; its response did not verify as a current observation (signature or claims)",
    });
    expect(stack.kernel.get(id)?.state).toBe("suspended");
    // The control: the same operation under the trusted key surfaces its state.
    expect(await trusted.transition(id, "resume")).toMatchObject({ ok: true, status: 200, state: "active" });

    const revoked = missionOf(await issue());
    const ended = await untrusted.revoke(revoked);
    expect(ended).toEqual({
      id: revoked, operation: "revoke", ok: true, status: 204,
      detail: "ending confirmed, signed evidence unavailable; read the Mission again",
    });
    expect(stack.kernel.get(revoked)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    const control = missionOf(await issue());
    expect(await trusted.revoke(control)).toMatchObject({ ok: true, status: 204, state: "terminated", reason: "revoked" });
  });

  it("the operator console surfaces no signed state from a Lifecycle response of another media type, though its JWS verifies under the trusted key; the operation still takes effect and reports the endpoint's success (@spec status#mission-status-response, D1463)", async () => {
    const consoleOps = protectedConsoleOperations({
      issuer: ISSUER,
      recordOperator: operator(),
      lifecycleConsole: lifecycleConsole(),
      evidence: async () => ({
        token: readerToken,
        issuer: ISSUER,
        reader: "ap-agent",
        keys: statusEvidenceKeys(ISSUER, { kid: TOPOLOGY.keys.asStatus.kid, algs: [TOPOLOGY.keys.asStatus.alg], allowLoopbackHttp: true }),
      }),
      trustedKids: [TOPOLOGY.keys.asStatus.kid],
      allowLoopbackHttp: true,
    });
    const id = missionOf(await issue());
    const realFetch = globalThis.fetch;
    const relabel = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const res = await realFetch(input, init);
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (init?.method !== "POST" || !url.endsWith("/mission/lifecycle")) return res;
      return new Response(await res.text(), { status: res.status, headers: { "content-type": "text/plain" } });
    });
    try {
      expect(await consoleOps.transition(id, "suspend")).toEqual({
        id, operation: "suspend", ok: true, status: 200,
        detail: "suspend answered 200; its response did not verify as a current observation (unexpected media type)",
      });
    } finally {
      relabel.mockRestore();
    }
    expect(stack.kernel.get(id)?.state).toBe("suspended");
    // The control: the same console and response, under its own media type.
    expect(await consoleOps.transition(id, "resume")).toMatchObject({ ok: true, status: 200, state: "active" });
  });

  it("revocation: the Mission's own client cannot end it and the operator's credential reads nothing; the operator's DELETE ends it, the separately authorized signed read confirms it terminated revoked (ending confirmed with signed evidence), and the refresh is then refused mission_error revoked", async () => {
    const issued = await issue();
    const id = missionOf(issued);
    const sign = await clientAssertionSigner(ISSUER, authServer().agentClientJwk);
    // The client's strongest token: asked for ending too, it is granted its record grant's mission:read alone.
    const asked = await clientCredentials(await sign(), RECORDS, "mission:read mission:end");
    expect(asked).toMatchObject({ status: 200, body: { scope: "mission:read" } });
    const byClient = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization: `Bearer ${String(asked.body.access_token)}` } });
    expect(byClient.status).toBe(403);
    expect(byClient.headers.get("www-authenticate")).toMatch(/^Bearer error="insufficient_scope", scope="mission:end"/);
    const operatorRead = await fetch(`${RECORDS}/${encodeURIComponent(id)}`, {
      headers: { authorization: operatorBasic(operator()), accept: "application/mission-status-response+jwt", "mission-nonce": freshMissionNonce() },
    });
    expect(operatorRead.status).toBe(401);
    expect(stack.kernel.get(id)?.state).toBe("active");

    const result = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, id, operator: operator(), evidence: evidenceAs(readerToken) });
    expect(result.del).toEqual({ kind: "ended" });
    expect(result.evidence).toMatchObject({ kind: "verified", state: "terminated", reason: "revoked" });
    expect(result.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed with signed evidence" });
    expect(stack.kernel.get(id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });

    const refreshToken = issued.artifacts.token.response.refresh_token;
    expect(typeof refreshToken).toBe("string");
    const refreshed = await token({ grant_type: "refresh_token", refresh_token: String(refreshToken) }, issued.dpopKeys);
    expect(refreshed.status).toBe(400);
    expect(refreshed.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
    expect(refreshed.body.access_token).toBeUndefined();
  });

  it("a failed evidence read never reports a confirmed ending as failed: a reader the token endpoint refuses gives ending confirmed, caller lacks evidence authorization, and an unreachable token endpoint gives ending confirmed, signed evidence unavailable", async () => {
    const refusedId = missionOf(await issue());
    const { privateKey } = await generateKeyPair("ES256", { extractable: true });
    const wrongKey = await clientAssertionSigner(ISSUER, { ...(await exportJWK(privateKey)) } as Record<string, unknown>);
    await expect(
      revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, id: refusedId, operator: operator(), evidence: evidenceAs(() => recordReadToken(`${ISSUER}/token`, RECORDS, wrongKey)) }),
    ).resolves.toMatchObject({
      del: { kind: "ended" },
      evidence: { kind: "unauthorized", status: 401 },
      interpretation: { ending: "confirmed", message: "ending confirmed, caller lacks evidence authorization" },
    });
    expect(stack.kernel.get(refusedId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });

    const unreachableId = missionOf(await issue());
    const sign = await clientAssertionSigner(ISSUER, authServer().agentClientJwk);
    await expect(
      revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, id: unreachableId, operator: operator(), evidence: evidenceAs(() => recordReadToken("http://127.0.0.1:1/token", RECORDS, sign)) }),
    ).resolves.toMatchObject({
      del: { kind: "ended" },
      evidence: { kind: "unavailable" },
      interpretation: { ending: "confirmed", message: "ending confirmed, signed evidence unavailable" },
    });
    expect(stack.kernel.get(unreachableId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("a conditional DELETE whose tag does not match is refused 412 with the Mission unchanged and no evidence read: conditional revocation refused, obtain fresh state", async () => {
    const id = missionOf(await issue());
    const version = stack.kernel.get(id)?.version;
    let reads = 0;
    const result = await revokeWithEvidence({
      allowLoopbackHttp: true,
      issuer: ISSUER,
      id,
      operator: operator(),
      ifMatch: '"stale"',
      evidence: evidenceAs(async () => {
        reads += 1;
        return readerToken();
      }),
    });
    expect(result.del).toEqual({ kind: "precondition-failed" });
    expect(result.evidence).toEqual({ kind: "not-read" });
    expect(reads).toBe(0);
    expect(result.interpretation).toEqual({ ending: "unchanged", message: "conditional revocation refused", next: "obtain fresh state" });
    expect(stack.kernel.get(id)).toMatchObject({ state: "active", version });
  });
});
