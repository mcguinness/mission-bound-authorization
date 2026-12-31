/**
 * @spec authority-server#mission-join (#818)
 *
 * Shared by the MAS pilot's end-to-end test files: the OpenFGA connection the
 * pilot's Resource policy reads (a live OpenFGA, so the files using it are
 * skipped without one), a pilot whose decision requests are recorded, and the
 * estate-side client steps (approve a Mission, obtain an estate token, call a
 * tool with a `Mission-Reference`).
 */

import { generateKeyPair } from "jose";
import { MemoryScopeBindingLedger, type ScopeBindingLedger } from "../src/mas-pilot/scope-binding-ledger.js";
import { validateMissionIntent } from "@mission/authorization-server";
import { TOPOLOGY } from "@mission/demo-data";
import { CANONICAL_RESOURCE, canonicalHtu, createHttpMediatedClient, type DpopKeys, dpopProofFor } from "@mission/mcp-payments";
import type { EvaluationRequest } from "@mission/pdp";
import { composeMasPilot, type MasPilot, type MasPilotParts } from "../src/mas-pilot/compose.js";
import { loadMasPilotConfig, type MasPilotConfig } from "../src/mas-pilot/config.js";
import { obtainEstateToken } from "../src/mas-pilot/estate-client.js";
import { resourcePolicyAdmin } from "../src/resource-policy-admin.js";
import type { ResourcePolicyStore } from "../src/resource-policy-store.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const CA = process.env.OPENFGA_CA_CERT;

/** The OpenFGA the pilot's Resource policy reads: the environment's, else the shipped topology's. */
export const OPENFGA = {
  apiUrl: process.env.OPENFGA_HTTP_URL ?? TOPOLOGY.openfga.url,
  presharedKey: process.env.OPENFGA_PRESHARED_KEY ?? TOPOLOGY.openfga.presharedKey,
  ...(CA ? { caCertPath: CA } : {}),
};

/** Whether a live OpenFGA answers; the pilot's end-to-end files are skipped without one. */
export async function openfgaReachable(): Promise<boolean> {
  try {
    if (CA) process.env.NODE_EXTRA_CA_CERTS = CA;
    return (await fetch(`${OPENFGA.apiUrl}/healthz`, { headers: { authorization: `Bearer ${OPENFGA.presharedKey}` } })).ok;
  } catch {
    return false;
  }
}

/**
 * The pilot configuration with its estate moved to `port`: every place the
 * configuration names the estate issuer (the estate itself, the contract's
 * rows and scope mapping, the route table) names the moved one. Two test
 * files that each run an estate run in parallel, so each needs its own port.
 */
export function relocateEstate(config: MasPilotConfig, port: number): MasPilotConfig {
  const from = config.estate.issuer;
  const to = `http://${config.estate.host}:${port}`;
  const moved = JSON.parse(JSON.stringify(config).split(JSON.stringify(from).slice(1, -1)).join(to)) as MasPilotConfig;
  return { ...moved, estate: { ...moved.estate, issuer: to, port } };
}

export const READ_ACTIONS = ["payments:invoice.read", "payments:invoice.list", "payments:vendor.read"];

/**
 * The contract-stating scope values (#249 C.3b): the payments resource requires
 * a reference, so a Mission approved now carries the current contract's (D989),
 * and a joined credential's authority covers it only under a value whose
 * mapping states the same contract. The legacy values keep their meaning, a
 * mapping that states no contract, which joins only a Mission approved without
 * one. The values state the current contract, 2026-11-02 (#249, D1155); the
 * 2026-10-27 values stay recorded, joining a Mission approved under that
 * version within its retention.
 */
export const INVOICES_READ = "invoices.read.2026-11-02";
export const VENDORS_READ = "vendors.read.2026-11-02";
export const REMIT_SEND = "remit.send.2026-11-02";

export interface Credential {
  token: string;
  dpopKeys: DpopKeys;
}

/** A pilot over the live OpenFGA whose decision requests are recorded, so "reached the PDP" is observable. */
export async function composeRecorded(
  extra: {
    config?: MasPilotConfig;
    mappingNow?: () => Date;
    resourcePolicyStore?: ResourcePolicyStore;
    scopeBindings?: ScopeBindingLedger;
    introspectionEndpoint?: string;
    introspectionNow?: () => Date;
  } = {},
): Promise<{ pilot: MasPilot; requests: EvaluationRequest[] }> {
  const requests: EvaluationRequest[] = [];
  const pilot = await composeMasPilot({
    openfga: OPENFGA,
    resourcePolicyStore: extra.resourcePolicyStore ?? { bootstrap: "development" },
    scopeBindings: extra.scopeBindings ?? new MemoryScopeBindingLedger(),
    observeDecisionRequest: (request) => {
      requests.push(request);
    },
    config: extra.config ?? loadMasPilotConfig(),
    ...(extra.mappingNow ? { mappingNow: extra.mappingNow } : {}),
    ...(extra.introspectionEndpoint ? { introspectionEndpoint: extra.introspectionEndpoint } : {}),
    ...(extra.introspectionNow ? { introspectionNow: extra.introspectionNow } : {}),
  });
  return { pilot, requests };
}

/** A Mission the MAS kernel approves for `sub` and `clientId` in the Mission's own namespace. */
export function approve(
  pilot: MasPilot,
  sub: string,
  opts: { actions?: string[]; clientId?: string; delegable?: string; label: string; expiresAt?: string },
): string {
  const actions = opts.actions ?? READ_ACTIONS;
  const intent = validateMissionIntent(
    JSON.stringify({ goal: `MAS pilot: ${opts.label}`, target_resources: [CANONICAL_RESOURCE], expires_at: opts.expiresAt ?? LATER_EXPIRES_AT }),
  );
  return pilot.kernel.approve({
    intent,
    proposedAuthority: [
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions,
        constraints: {
          vendors: ["acme"],
          ...(actions.some((a) => !READ_ACTIONS.includes(a)) ? { max_amount: { amount: "500.00", currency: "USD" } } : {}),
        },
        ...(opts.delegable ? { delegation: { max_depth: 1, allowed_delegates: [{ sub: opts.delegable }] } } : {}),
      },
    ],
    subject: { iss: pilot.missionIssuer, sub },
    approver: { iss: pilot.missionIssuer, sub: "bob" },
    clientId: opts.clientId ?? "ap-agent",
    approvalEventId: `apev-mas-pilot-${opts.label}`,
  }).id;
}

/** An ordinary access token from the estate AS, for one of its registered clients and directory accounts. */
export async function estateToken(pilot: MasPilotParts, clientId: string, account: string, scope: string): Promise<Credential> {
  const registration = pilot.estateClients.get(clientId);
  if (!registration) throw new Error(`no estate client ${clientId}`);
  const dpopKeys = await generateKeyPair("ES256", { extractable: true });
  const result = await obtainEstateToken({
    issuer: pilot.estate.issuer,
    clientId,
    clientSecret: registration.client_secret,
    redirectUri: registration.redirect_uri,
    account,
    resource: CANONICAL_RESOURCE,
    scope,
    dpopKeys,
  });
  if (!result.ok) throw new Error(`estate token: ${JSON.stringify(result)}`);
  return { token: result.accessToken, dpopKeys };
}

export const reference = (pilot: MasPilotParts, missionId: string) => `id="${missionId}", issuer="${pilot.missionIssuer}"`;

/** One tool call over the gateway (or another route) with the propagated reference. */
export async function call(
  pilot: MasPilotParts,
  credential: Credential,
  missionId: string,
  tool: string,
  args: Record<string, unknown>,
  url = pilot.gateway.url,
) {
  const { client, close } = await createHttpMediatedClient(url, credential.token, credential.dpopKeys, {
    "mission-reference": reference(pilot, missionId),
  });
  try {
    return await client.callTool(tool, args);
  } finally {
    await close();
  }
}

/** `pnpm resource-policy` (its own code path), attached to this pilot's store and model. */
export function admin(pilot: MasPilotParts, ...argv: string[]): Promise<string> {
  return resourcePolicyAdmin(
    argv,
    {
      OPENFGA_STORE_ID: pilot.resourcePolicy.storeId,
      OPENFGA_MODEL_ID: pilot.resourcePolicy.modelId,
      OPENFGA_HTTP_URL: OPENFGA.apiUrl,
      OPENFGA_PRESHARED_KEY: OPENFGA.presharedKey,
      ...(OPENFGA.caCertPath ? { OPENFGA_CA_CERT: OPENFGA.caCertPath } : {}),
    },
    TOPOLOGY.openfga,
  );
}

/**
 * The HTTP status of an MCP `initialize` presenting `credential` with a fresh
 * DPoP proof at `url`: 401 or 503 when the route refuses the credential before
 * any session (and so before any PEP decision), 200 when it admits it.
 */
export async function handshakeStatus(pilot: MasPilotParts, credential: Credential, missionId: string, url = pilot.gateway.url): Promise<number> {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `DPoP ${credential.token}`,
      dpop: await dpopProofFor(credential.dpopKeys, canonicalHtu(url), "POST", credential.token),
      "mission-reference": reference(pilot, missionId),
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "mas-pilot-test", version: "0" } },
    }),
  });
  await res.arrayBuffer();
  return res.status;
}

/**
 * @spec mission-base#management, status#mission-status-request (W2 slice 4,
 * D1447): a signed Mission Status read at the MAS's record endpoint, as the
 * client whose fresh private-key-JWT assertions `assertion` signs: an endpoint
 * token by the client credentials grant (`mission:read`, the record endpoint
 * as its resource), then the signed GET for `audience` under a fresh nonce.
 * The token request's refusal answers in place of the read.
 */
export async function signedStatusAs(
  issuer: string,
  assertion: () => Promise<string>,
  missionId: string,
  audience: string = CANONICAL_RESOURCE,
): Promise<{ status: number; text: string; tokenStatus: number }> {
  const records = `${issuer}/missions`;
  const tokenRes = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: records,
      scope: "mission:read",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: await assertion(),
    }).toString(),
  });
  const grant = (await tokenRes.json()) as { access_token?: string };
  if (tokenRes.status !== 200 || typeof grant.access_token !== "string") {
    return { status: tokenRes.status, text: JSON.stringify(grant), tokenStatus: tokenRes.status };
  }
  const res = await fetch(`${records}/${encodeURIComponent(missionId)}`, {
    headers: {
      authorization: `Bearer ${grant.access_token}`,
      accept: "application/mission-status-response+jwt",
      "mission-nonce": Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url"),
      "mission-audience": audience,
    },
  });
  return { status: res.status, text: await res.text(), tokenStatus: 200 };
}
