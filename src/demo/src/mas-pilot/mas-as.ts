/**
 * @spec authority-server#lifecycle-and-state, mission#approval-authentication (#818 slice 5B)
 *
 * The pilot's MAS as the reference authorization server, one definition for
 * the separated MAS process (`mas-serve.ts`) and the in-process launcher
 * (`launcher.ts`): the pilot's derivation ceiling (`mas-policy.ts`), the
 * enrollment from `config/mas-pilot.json` `separated_mas.enrollment`, keyed
 * by client, each enrollee with its roles (PEP, PDP or both; #1591), the
 * Status clients given (the PDP's among them, #1407), and the
 * operator's two credentials at this MAS, both generated at each boot and
 * held in memory:
 *
 * - an approval-service principal (`MISSION_APPROVAL_SCOPE`, Approver `bob`),
 *   the shared demo's console path: it decides an approval on the AS's
 *   approval surface (`/interaction/{uid}/decide`) with headless
 *   adjudication. The published approval-authentication floor refuses
 *   high-risk authority approved this way; the pilot's gateway reserves
 *   exactly those classes for Mission-bound credentials, so the floor never
 *   binds on a joined read;
 * - a Lifecycle client (`private_key_jwt`, `mission_lifecycle`) for the
 *   advertised `mission_lifecycle_endpoint`: contain;
 * - a record operator (W2 slice 4, D1441 C and D, D1447): HTTP Basic
 *   credentials for the bodyless `DELETE` at the Mission Record endpoint,
 *   owning `ap-agent`'s Missions. Revocation is that `DELETE`; the operator
 *   reads nothing.
 *
 * The MAS adopts the record policy whole (D1441 B, D1447): Missions are
 * read and ended at `mission_record_endpoint`, the Status POST, the
 * development status GET and Lifecycle `revoke` are retired, and a PAR names
 * `mission_expires_in` and an Intent. Its record grants are `mission:read`
 * for `ap-agent` (its own Missions, the console's evidence read after a
 * revocation) and for each Status client registered with a `record` grant
 * (the PDP's signed reads, for the audiences that grant lists). No grant
 * carries `mission:end`.
 *
 * Its kernel's audit retention is the deployment's declared audit horizon
 * (`AUDIT_HORIZON_SECONDS`, `config/policy.json` `audit_horizon_s`: one year
 * after Mission expiry; #1560, D770), shared by the join evidence events, the
 * terminal tombstones and the activation policy snapshots, never the reusable
 * kernel's shorter default.
 *
 * The operator console (`operator-console.ts`) holds both and the submitting
 * agent's per-boot key (`BuiltAs.agentClientJwk`).
 */

import {
  type KernelStoreConfig,
  type BuiltAs,
  buildAuthorizationServer,
  type JoinAssertionDeployment,
  type LifecycleClientRegistration,
  MISSION_APPROVAL_SCOPE,
  MISSION_STATUS_SCOPE,
  type ServiceTokenPrincipal,
  type SigningKeySource,
} from "@mission/authorization-server";
import { randomBytes } from "node:crypto";
import { AUDIT_HORIZON_SECONDS } from "@mission/demo-data";
import { exportJWK, generateKeyPair, type JWK } from "jose";
import { newLifecycleConsole } from "../lifecycle-client.js";
import type { LifecycleConsoleCredentials } from "../lifecycle-client.js";
import type { MasPilotConfig } from "./config.js";
import { pilotMissionPolicy } from "./mas-policy.js";

/** The MAS's issuer: `http://{separated_mas.host}:{separated_mas.port}`, in either topology. */
export const masIssuer = (config: MasPilotConfig): string => `http://${config.separated_mas.host}:${config.separated_mas.port}`;

/** What the operator holds at the MAS: never configured, generated at this boot. */
export interface MasOperatorCredentials {
  /** The submitting agent's (`ap-agent`) private key, for its PAR and token requests. */
  agentClientJwk: Record<string, unknown>;
  /** The approval-service principal's token. */
  approvalToken: string;
  /** The Lifecycle client's identifier and private key. */
  lifecycle: LifecycleConsoleCredentials;
  /** The record operator's HTTP Basic credentials, for the `DELETE` that revokes. */
  recordOperator: RecordOperatorCredentials;
}

/** @spec mission-base#management (D1441 D): a record operator's HTTP Basic identifier and secret. */
export interface RecordOperatorCredentials {
  id: string;
  secret: string;
}

/** The pilot's record operator identifier. */
export const RECORD_OPERATOR_ID = "mas-pilot-record-operator";

export interface PilotMas {
  issuer: string;
  built: BuiltAs;
  operator: MasOperatorCredentials;
}

/**
 * @spec status#mission-status-authentication (#1407): a client of the MAS's
 * Mission Status endpoint: its identifier and the PUBLIC half of its signing
 * key. The private half stays with the client.
 */
export interface StatusClientRegistration {
  client_id: string;
  jwks: { keys: Record<string, unknown>[] };
  /**
   * @spec status#mission-status-response (#1682, D795): the disclosure
   * privileges the MAS binds to this client. A PDP's policy view commits
   * `authority_hash`, the correlation use Status authorizes, so the client
   * that runs a PDP registers `provenance`; any other Status client
   * registers none.
   */
  disclose?: readonly string[];
  /**
   * @spec mission-base#management (W2 slice 4, D1441 B, D1447): the grant
   * types the client's own registration lists at the MAS's token endpoint:
   * `client_credentials`, for an endpoint token, or none. The MAS never adds
   * it.
   */
  grant_types?: readonly "client_credentials"[];
  /**
   * @spec mission-base#management, status#mission-status-authentication
   * (D1441 A, D1447): the MAS's record grant for this client, `mission:read`
   * for the audiences listed, under which it reads Missions as the signed
   * representation. Absent, it reads nothing at the record endpoint. Its
   * Mission and disclosure authorization stay the Status client's
   * (`mission_status`, Join Disclosure enrollment, `disclose`).
   */
  record?: { audiences: readonly string[] };
}

/**
 * A Status client's signing key, generated where the client runs: the private
 * JWK (with its `kid`) for the client, and the registration the MAS needs.
 * `recordRead` asks for a record grant for those audiences, and lists
 * `client_credentials` in the registration so the client can obtain its
 * endpoint token.
 */
export async function newStatusClientKey(
  clientId: string,
  options: { disclose?: readonly string[]; recordRead?: { audiences: readonly string[] } } = {},
): Promise<{ privateJwk: JWK; registration: StatusClientRegistration }> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const kid = `${clientId}-${crypto.randomUUID().slice(0, 8)}`;
  return {
    privateJwk: { ...(await exportJWK(privateKey)), kid, alg: "ES256" },
    registration: {
      client_id: clientId,
      jwks: { keys: [{ ...(await exportJWK(publicKey)), kid, alg: "ES256", use: "sig" }] },
      ...(options.disclose ? { disclose: options.disclose } : {}),
      ...(options.recordRead ? { grant_types: ["client_credentials"] as const, record: { audiences: options.recordRead.audiences } } : {}),
    },
  };
}

/**
 * `MAS_PILOT_STATUS_CLIENTS`: a JSON array of Status client registrations,
 * at least one, each a `client_id` and a JWKS of public keys only, and
 * optionally the client's `disclose` privileges (#1682), the `grant_types` its
 * registration lists (`client_credentials` only) and its `record` grant
 * (`audiences`, a non-empty array of strings).
 */
export function parseStatusClients(raw: string | undefined): StatusClientRegistration[] {
  if (raw === undefined || raw === "") throw new Error("MAS_PILOT_STATUS_CLIENTS registers no Status client");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("MAS_PILOT_STATUS_CLIENTS is not JSON");
  }
  if (!Array.isArray(parsed) || parsed.length === 0) throw new Error("MAS_PILOT_STATUS_CLIENTS must be a non-empty array");
  return parsed.map((c, i) => {
    const entry = c as { client_id?: unknown; jwks?: { keys?: unknown }; disclose?: unknown; grant_types?: unknown; record?: { audiences?: unknown } };
    if (typeof entry.client_id !== "string" || entry.client_id === "" || !Array.isArray(entry.jwks?.keys)) {
      throw new Error(`MAS_PILOT_STATUS_CLIENTS[${i}] must have a client_id and a jwks with keys`);
    }
    if (entry.disclose !== undefined && !(Array.isArray(entry.disclose) && entry.disclose.every((d) => typeof d === "string"))) {
      throw new Error(`MAS_PILOT_STATUS_CLIENTS[${i}].disclose must be an array of strings`);
    }
    if (entry.grant_types !== undefined && !(Array.isArray(entry.grant_types) && entry.grant_types.every((g) => g === "client_credentials"))) {
      throw new Error(`MAS_PILOT_STATUS_CLIENTS[${i}].grant_types may list only client_credentials`);
    }
    const audiences = entry.record?.audiences;
    if (
      entry.record !== undefined &&
      !(Array.isArray(audiences) && audiences.length > 0 && audiences.every((a) => typeof a === "string" && a !== ""))
    ) {
      throw new Error(`MAS_PILOT_STATUS_CLIENTS[${i}].record must name its audiences, a non-empty array of strings`);
    }
    return {
      client_id: entry.client_id,
      jwks: { keys: entry.jwks.keys as Record<string, unknown>[] },
      ...(entry.disclose !== undefined ? { disclose: entry.disclose as string[] } : {}),
      ...(entry.grant_types !== undefined ? { grant_types: entry.grant_types as "client_credentials"[] } : {}),
      ...(entry.record !== undefined ? { record: { audiences: audiences as string[] } } : {}),
    };
  });
}

export interface PilotMasOptions {
  /**
   * The Mission Status endpoint's clients, each holding `mission_status`
   * (#1407): the PDP's (`separated_mas.pdp_client_id`) among them. Absent: no
   * client reads Status here.
   */
  statusClients?: readonly StatusClientRegistration[];
  signingKeys?: SigningKeySource;
  kernelStore?: KernelStoreConfig;
  /** @spec authority-server#join-assertion (#1454): serve the Join Assertion endpoint with this deployment. */
  joinAssertions?: JoinAssertionDeployment;
  /**
   * The record operator's secret (at least 32 characters), where the
   * operator supplies one. Absent, one is generated at this boot and held by
   * the operator console only.
   */
  recordOperatorSecret?: string;
  now?: () => Date;
}

/** Build (not start) the pilot's MAS: the reference authorization server under the pilot's policy. */
export async function buildPilotMas(config: MasPilotConfig, opts: PilotMasOptions = {}): Promise<PilotMas> {
  const issuer = masIssuer(config);
  const separated = config.separated_mas;
  const { policy, authoritySources } = pilotMissionPolicy(config);
  const approvalToken = crypto.randomUUID();
  const lifecycle = await newLifecycleConsole("mas-pilot-lifecycle-console");
  const principals: Record<string, ServiceTokenPrincipal> = {
    [approvalToken]: {
      principal_id: "svc:mas-pilot-approver",
      scopes: [MISSION_APPROVAL_SCOPE],
      approver: { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) },
    },
  };
  const statusClients: LifecycleClientRegistration[] = (opts.statusClients ?? []).map((c) => ({
    client_id: c.client_id,
    client_name: `${c.client_id} (MAS pilot Status client)`,
    jwks: c.jwks,
    grants: [MISSION_STATUS_SCOPE],
    // @spec status#mission-status-response (#1682, D795): the registration's
    // own disclosure privileges, nothing inferred from enrollment.
    ...(c.disclose !== undefined ? { disclose: c.disclose } : {}),
    // D1441 B: the grant types the registration itself lists, never added.
    ...(c.grant_types !== undefined ? { grant_types: c.grant_types } : {}),
  }));
  const recordOperator: RecordOperatorCredentials = {
    id: RECORD_OPERATOR_ID,
    secret: opts.recordOperatorSecret ?? randomBytes(32).toString("base64url"),
  };
  const built = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    ...(opts.signingKeys ? { signingKeys: opts.signingKeys } : {}),
    ...(opts.kernelStore ? { kernelStore: opts.kernelStore } : {}),
    // @spec authority-server#join-assertion-artifact (#1560, D770): the
    // deployment's one-year declaration, not the kernel's 90-day default.
    auditRetentionSeconds: AUDIT_HORIZON_SECONDS,
    derivationPolicy: policy as never,
    authoritySources: authoritySources as never,
    serviceTokenPrincipals: principals,
    lifecycleClients: [lifecycle.registration as LifecycleClientRegistration, ...statusClients],
    // @spec mission-base#management (W2 slice 4, D1441 B, D1447): the record
    // policy, adopted whole. `mission:read` only: `ap-agent` for its own
    // Missions, and each Status client for the audiences its record grant
    // lists. The operator ends `ap-agent`'s Missions and reads nothing.
    missionRecords: {
      clients: [
        { id: "ap-agent", scopes: ["mission:read"] },
        ...(opts.statusClients ?? []).flatMap((c) =>
          c.record ? [{ id: c.client_id, scopes: ["mission:read" as const], audiences: [...c.record.audiences] }] : [],
        ),
      ],
      operators: [{ ...recordOperator, owners: ["ap-agent"] }],
    },
    // @spec authority-server#join-disclosure: keyed by the authenticated
    // Status client, the identity the response's `sub` names (#1407).
    joinEnrollment: Object.fromEntries(
      separated.enrollment.map((e) => [e.client_id, { roles: e.roles, enforcementScopes: e.enforcement_scopes }]),
    ),
    ...(opts.joinAssertions ? { joinAssertions: opts.joinAssertions } : {}),
    ...(opts.now ? { now: opts.now } : {}),
  });
  return {
    issuer,
    built,
    operator: { agentClientJwk: built.agentClientJwk, approvalToken, lifecycle: lifecycle.credentials, recordOperator },
  };
}
