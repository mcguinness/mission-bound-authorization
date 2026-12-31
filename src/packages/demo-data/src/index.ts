/**
 * Seed data (single source of demo state; PLAN.md runbook). The values live in
 * static JSON under the repo-root `config/` directory and are loaded + validated
 * at module init; editing the JSON needs no recompile. Keys for the agent client
 * are still generated per boot: nothing here is deterministic across restarts
 * (D25).
 */

import { createPublicKey } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve as resolvePath } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ACTION_PHASES,
  type ActionPhase,
  type AuthorityDependencyDeclaration,
  type AuthorityEntry,
  actionOutsideGrammar,
  assertContractDescriptors,
  carriesHttpUserinfo,
  computeAnchor,
  containmentSelectorViolation,
  DuplicateMemberError,
  EvaluationContextBindingDeclarations,
  GOVERNED_POLICY_TYP,
  type IdentityStateRecord,
  isAbsoluteUri,
  isActionPhase,
  isAuthorityEntry,
  NARROWING_UNDECLARED,
  type NarrowingDeclaration,
  parseAuthorityDependencyDeclarations,
  parseScopeProjectionMapping,
  parseStrictJson,
  ResourceContractDeclarations,
  type ResourceContractRef,
  refusedEntryMember,
  resolveNarrowing,
  resourceMatchViolation,
  type ScopeProjectionMapping,
  ScopeProjectionMappingError,
  unimplementedDomainClaim,
  unsupportedActionFamily,
  unsupportedDelegationMember,
  unsupportedEntryMember,
} from "@mission/core";
import { exportJWK, generateKeyPair } from "jose";

/** Fail-fast config error naming the offending file (cf. IntentError style). */
class ConfigError extends Error {
  constructor(file: string, message: string) {
    super(`[config:${file}] ${message}`);
    this.name = "ConfigError";
  }
}

/**
 * Resolve the `config/` directory module-relative (never via process.cwd), so
 * loading works under vitest, the tsx demo launchers, and standalone service
 * imports alike. `MISSION_CONFIG_DIR` overrides; otherwise walk parent dirs from
 * this module until a `config/` holding `topology.json` is found.
 */
function resolveConfigDir(): string {
  const override = process.env.MISSION_CONFIG_DIR;
  if (override) return override;
  let dir = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = join(dir, "config");
    if (existsSync(join(candidate, "topology.json"))) return candidate;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new ConfigError(
    "topology.json",
    "could not locate config/ directory (searched upward from module; set MISSION_CONFIG_DIR)",
  );
}

const CONFIG_DIR = resolveConfigDir();

function readJson(file: string): unknown {
  const path = join(CONFIG_DIR, file);
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new ConfigError(file, `missing config file at ${path}`);
  }
  try {
    return JSON.parse(text);
  } catch (e) {
    throw new ConfigError(file, `invalid JSON: ${(e as Error).message}`);
  }
}

/**
 * The EXACT octets of a config file, as a UTF-8 string. Distinct from
 * {@link readJson}: a caller that commits to a retrieved representation
 * (@spec capability-binding#capability-source-binding, `catalog_digest`) must
 * hash the bytes it was served, not a re-serialization of a parse of them.
 */
function readText(file: string): string {
  const path = join(CONFIG_DIR, file);
  try {
    return readFileSync(path, "utf8");
  } catch {
    throw new ConfigError(file, `missing config file at ${path}`);
  }
}

function asArray(file: string, v: unknown, ctx: string): unknown[] {
  if (!Array.isArray(v)) throw new ConfigError(file, `${ctx} must be an array`);
  return v;
}

function asObject(file: string, v: unknown, ctx: string): Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v)) {
    throw new ConfigError(file, `${ctx} must be an object`);
  }
  return v as Record<string, unknown>;
}

function reqString(file: string, obj: Record<string, unknown>, key: string, ctx: string): string {
  const v = obj[key];
  if (typeof v !== "string" || v.length === 0) {
    throw new ConfigError(file, `${ctx}.${key} must be a non-empty string`);
  }
  return v;
}

function reqStringArray(
  file: string,
  obj: Record<string, unknown>,
  key: string,
  ctx: string,
): string[] {
  const v = obj[key];
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) {
    throw new ConfigError(file, `${ctx}.${key} must be a string array`);
  }
  return v as string[];
}

/**
 * An OPTIONAL map of string -> string array (e.g. audience -> resource URIs).
 * Absent is valid (returns undefined, the caller's identity-default case);
 * present MUST be an object whose every value is a non-empty string array.
 */
function optStringArrayMap(
  file: string,
  obj: Record<string, unknown>,
  key: string,
  ctx: string,
): Record<string, string[]> | undefined {
  const v = obj[key];
  if (v === undefined) return undefined;
  if (v === null || typeof v !== "object" || Array.isArray(v)) {
    throw new ConfigError(file, `${ctx}.${key} must be an object mapping strings to string arrays`);
  }
  const out: Record<string, string[]> = {};
  for (const [k, arr] of Object.entries(v as Record<string, unknown>)) {
    if (!Array.isArray(arr) || !arr.every((x) => typeof x === "string")) {
      throw new ConfigError(file, `${ctx}.${key}.${k} must be a string array`);
    }
    out[k] = arr as string[];
  }
  return out;
}

function reqEnum<T extends string>(
  file: string,
  obj: Record<string, unknown>,
  key: string,
  ctx: string,
  allowed: readonly T[],
): T {
  const v = reqString(file, obj, key, ctx);
  if (!(allowed as readonly string[]).includes(v)) {
    throw new ConfigError(file, `${ctx}.${key} must be one of ${allowed.join(", ")}`);
  }
  return v as T;
}

function reqBoolean(file: string, obj: Record<string, unknown>, key: string, ctx: string): boolean {
  const v = obj[key];
  if (typeof v !== "boolean") {
    throw new ConfigError(file, `${ctx}.${key} must be a boolean`);
  }
  return v;
}

function reqNumber(file: string, obj: Record<string, unknown>, key: string, ctx: string): number {
  const v = obj[key];
  if (typeof v !== "number" || !Number.isFinite(v)) {
    throw new ConfigError(file, `${ctx}.${key} must be a number`);
  }
  return v;
}

export interface TopologyKey {
  kid: string;
  alg: string;
  /**
   * @spec #831 C: the `kid`s this deployment's consumers trust for the key's
   * role, when they differ from `kid` alone: during a rotation the operator
   * adds the next generation's `kid` here before activating it, and removes a
   * withdrawn one. The signer never reads it. Read through {@link trustedKids}.
   */
  trusted?: readonly string[];
}

/** The `kid`s consumers trust for a key's role: its `trusted` list, or its `kid` alone. */
export function trustedKids(key: TopologyKey): readonly string[] {
  return key.trusted ?? [key.kid];
}

/**
 * @spec txn-authorization#two-phase-expiry — one Challenge-Issuing Resource's
 * transaction-authorization deployment parameters: where its challenge-signing
 * keys are published (the `txn_challenge_jwks_uri` path, resolved against the
 * running resource's origin), which algorithms it signs with, and the three
 * INDEPENDENT lifetimes the profile keeps apart -- the challenge's admission
 * window, the pending workflow's own lifetime, and the deployment maximum for
 * an issued transaction token.
 */
export interface TxnChallengeTopology {
  jwksPath: string;
  signingAlgValuesSupported: string[];
  challengeLifetimeSeconds: number;
  workflowLifetimeSeconds: number;
  maxTokenLifetimeSeconds: number;
}

/** The full deployment topology (issuers, ports, ttls, keys, resources). */
/** One entry of {@link Topology.crossDomainClients}. */
export interface CrossDomainClientRegistration {
  /** The target Resource AS's issuer identifier. */
  targetAs: string;
  /** The requesting client's identifier at this (the originating) AS. */
  clientId: string;
  /** That client's registration at the target Resource AS. */
  destinationClientId: string;
}

function reqCrossDomainClients(
  file: string,
  obj: Record<string, unknown>,
  key: string,
  ctx: string,
): CrossDomainClientRegistration[] {
  const v = obj[key];
  if (!Array.isArray(v)) throw new ConfigError(file, `${ctx}.${key} must be an array`);
  return v.map((raw, i) => {
    const entry = asObject(file, raw, `${ctx}.${key}[${i}]`);
    return {
      targetAs: reqString(file, entry, "targetAs", `${ctx}.${key}[${i}]`),
      clientId: reqString(file, entry, "clientId", `${ctx}.${key}[${i}]`),
      destinationClientId: reqString(file, entry, "destinationClientId", `${ctx}.${key}[${i}]`),
    };
  });
}

export interface Topology {
  resources: { payments: string; saas: string; hrFiles: string; plainRs: string };
  txnChallenge: { payments: TxnChallengeTopology };
  issuers: { as: string; ras: string; transparency: string; pdp: string };
  /**
   * Legacy mode (#2095): the issuer identifiers the demo client drives in the
   * reference's default configuration. Absent is an empty list. Read through
   * {@link legacyIssuers}.
   */
  legacyIssuers: readonly string[];
  endpoints: { arsIntake: string };
  ports: { as: number; console: number };
  ttls: {
    accessTokenSeconds: number;
    rasLocalTokenSeconds: number;
    approvalSeconds: number;
    maxApprovalAgeSeconds: number;
  };
  devServiceToken: string;
  /**
   * @spec cross-domain#validation-at-resource-as (S-12) — the destination-local
   * client_id the RAS stamps on every local token it mints, identifying the
   * redeeming client in the RAS's own namespace. The RAS has no separate
   * client-registration model; this is that registration's one entry.
   */
  rasLocalClientId: string;
  /**
   * @spec cross-domain#pre-established-trust, #cross-domain-grant (#1166,
   * D510) — the originating AS's destination-scoped mapping from each client
   * that may request a projection to its registration at each target Resource
   * AS (ID-JAG -04 Section 5). A list, not a map, so an ambiguous mapping (two
   * entries for one client and target) is representable and refused.
   */
  crossDomainClients: CrossDomainClientRegistration[];
  keys: {
    asToken: TopologyKey;
    asStatus: TopologyKey;
    asTxn: TopologyKey;
    rsTxn: TopologyKey;
    pdpDenial: TopologyKey;
    pdpEvidence: TopologyKey;
    pdpDecisionEvidence: TopologyKey;
    transparency: TopologyKey;
    rasToken: TopologyKey;
    crossDomain: TopologyKey;
    asContinuation: TopologyKey;
  };
  openfga: { url: string; presharedKey: string };
  /**
   * @spec runtime#idempotency (#917): the deployment's durable stores.
   * `pdpIdempotencyClaims.file` is the PDP's Exact claim domain: one SQLite
   * file one PDP process opens single-writer. A relative path resolves against
   * the directory holding `config/`, so the loaded value is always absolute.
   * `pepWriteReservations.file` (#918) is the enforcing PEP's reservation and
   * retention store for keyed reversible writes: a separate file, opened
   * single-writer by that PEP alone, never shared with the PDP's.
   * `pepEvidenceRetention.file` (#821) is the same PEP's evidence retention
   * store: the records it retains and its per-emitter sequences.
   */
  stores: {
    pdpIdempotencyClaims: { file: string };
    pepWriteReservations: { file: string };
    pepEvidenceRetention: { file: string };
  };
}

function reqTxnChallenge(
  file: string,
  obj: Record<string, unknown>,
  key: string,
  ctx: string,
): TxnChallengeTopology {
  const t = asObject(file, obj[key], `${ctx}.${key}`);
  return {
    jwksPath: reqString(file, t, "jwksPath", `${ctx}.${key}`),
    signingAlgValuesSupported: reqStringArray(
      file,
      t,
      "signingAlgValuesSupported",
      `${ctx}.${key}`,
    ),
    challengeLifetimeSeconds: reqNumber(file, t, "challengeLifetimeSeconds", `${ctx}.${key}`),
    workflowLifetimeSeconds: reqNumber(file, t, "workflowLifetimeSeconds", `${ctx}.${key}`),
    maxTokenLifetimeSeconds: reqNumber(file, t, "maxTokenLifetimeSeconds", `${ctx}.${key}`),
  };
}

function reqKey(file: string, obj: Record<string, unknown>, key: string, ctx: string): TopologyKey {
  const k = asObject(file, obj[key], `${ctx}.${key}`);
  const trusted =
    k.trusted === undefined ? undefined : reqStringArray(file, k, "trusted", `${ctx}.${key}`);
  if (trusted && (trusted.length === 0 || trusted.some((t) => t.length === 0))) {
    throw new ConfigError(file, `${ctx}.${key}.trusted must list at least one non-empty kid`);
  }
  return {
    kid: reqString(file, k, "kid", `${ctx}.${key}`),
    alg: reqString(file, k, "alg", `${ctx}.${key}`),
    ...(trusted ? { trusted } : {}),
  };
}

/**
 * A list of issuer identifiers: each an http or https URL with no query or
 * fragment, none repeated. The client compares them as exact strings.
 */
function issuerIdentifiers(source: string, values: readonly string[], ctx: string): string[] {
  for (const value of values) {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new ConfigError(source, `${ctx} lists ${JSON.stringify(value)}, which is not a URL`);
    }
    if ((url.protocol !== "http:" && url.protocol !== "https:") || /[?#]/.test(value)) {
      throw new ConfigError(
        source,
        `${ctx} lists ${JSON.stringify(value)}, which is not an issuer identifier`,
      );
    }
  }
  if (new Set(values).size !== values.length)
    throw new ConfigError(source, `${ctx} lists an issuer twice`);
  return [...values];
}

function loadTopology(): Topology {
  const file = "topology.json";
  const root = asObject(file, readJson(file), "topology");
  const resources = asObject(file, root.resources, "resources");
  const txnChallenge = asObject(file, root.txnChallenge, "txnChallenge");
  const issuers = asObject(file, root.issuers, "issuers");
  const endpoints = asObject(file, root.endpoints, "endpoints");
  const ports = asObject(file, root.ports, "ports");
  const ttls = asObject(file, root.ttls, "ttls");
  const keys = asObject(file, root.keys, "keys");
  const openfga = asObject(file, root.openfga, "openfga");
  const stores = asObject(file, root.stores, "stores");
  const claimStore = asObject(file, stores.pdpIdempotencyClaims, "stores.pdpIdempotencyClaims");
  const reservationStore = asObject(
    file,
    stores.pepWriteReservations,
    "stores.pepWriteReservations",
  );
  const claimFile = resolvePath(
    dirname(CONFIG_DIR),
    reqString(file, claimStore, "file", "stores.pdpIdempotencyClaims"),
  );
  const reservationFile = resolvePath(
    dirname(CONFIG_DIR),
    reqString(file, reservationStore, "file", "stores.pepWriteReservations"),
  );
  // @spec runtime#idempotency (#918, D223): the PEP's reservations are
  // separate from the PDP's claims; one file for both is refused here.
  if (claimFile === reservationFile) {
    throw new ConfigError(
      file,
      "stores.pepWriteReservations.file must differ from stores.pdpIdempotencyClaims.file",
    );
  }
  const retentionStore = asObject(file, stores.pepEvidenceRetention, "stores.pepEvidenceRetention");
  const retentionFile = resolvePath(
    dirname(CONFIG_DIR),
    reqString(file, retentionStore, "file", "stores.pepEvidenceRetention"),
  );
  // #821: each durable store is its own single-writer file.
  if (retentionFile === claimFile || retentionFile === reservationFile) {
    throw new ConfigError(
      file,
      "stores.pepEvidenceRetention.file must differ from every other store's file",
    );
  }
  return {
    resources: {
      payments: reqString(file, resources, "payments", "resources"),
      saas: reqString(file, resources, "saas", "resources"),
      hrFiles: reqString(file, resources, "hrFiles", "resources"),
      plainRs: reqString(file, resources, "plainRs", "resources"),
    },
    txnChallenge: {
      payments: reqTxnChallenge(file, txnChallenge, "payments", "txnChallenge"),
    },
    issuers: {
      as: reqString(file, issuers, "as", "issuers"),
      ras: reqString(file, issuers, "ras", "issuers"),
      transparency: reqString(file, issuers, "transparency", "issuers"),
      pdp: reqString(file, issuers, "pdp", "issuers"),
    },
    legacyIssuers:
      root.legacyIssuers === undefined
        ? []
        : issuerIdentifiers(
            file,
            reqStringArray(file, root, "legacyIssuers", "topology"),
            "topology.legacyIssuers",
          ),
    endpoints: {
      arsIntake: reqString(file, endpoints, "arsIntake", "endpoints"),
    },
    ports: {
      as: reqNumber(file, ports, "as", "ports"),
      console: reqNumber(file, ports, "console", "ports"),
    },
    ttls: {
      accessTokenSeconds: reqNumber(file, ttls, "accessTokenSeconds", "ttls"),
      rasLocalTokenSeconds: reqNumber(file, ttls, "rasLocalTokenSeconds", "ttls"),
      approvalSeconds: reqNumber(file, ttls, "approvalSeconds", "ttls"),
      maxApprovalAgeSeconds: reqNumber(file, ttls, "maxApprovalAgeSeconds", "ttls"),
    },
    devServiceToken: reqString(file, root, "devServiceToken", "topology"),
    rasLocalClientId: reqString(file, root, "rasLocalClientId", "topology"),
    crossDomainClients: reqCrossDomainClients(file, root, "crossDomainClients", "topology"),
    keys: {
      asToken: reqKey(file, keys, "asToken", "keys"),
      asStatus: reqKey(file, keys, "asStatus", "keys"),
      asTxn: reqKey(file, keys, "asTxn", "keys"),
      rsTxn: reqKey(file, keys, "rsTxn", "keys"),
      pdpDenial: reqKey(file, keys, "pdpDenial", "keys"),
      pdpEvidence: reqKey(file, keys, "pdpEvidence", "keys"),
      pdpDecisionEvidence: reqKey(file, keys, "pdpDecisionEvidence", "keys"),
      transparency: reqKey(file, keys, "transparency", "keys"),
      rasToken: reqKey(file, keys, "rasToken", "keys"),
      crossDomain: reqKey(file, keys, "crossDomain", "keys"),
      asContinuation: reqKey(file, keys, "asContinuation", "keys"),
    },
    openfga: {
      url: reqString(file, openfga, "url", "openfga"),
      presharedKey: reqString(file, openfga, "presharedKey", "openfga"),
    },
    stores: {
      pdpIdempotencyClaims: { file: claimFile },
      pepWriteReservations: { file: reservationFile },
      pepEvidenceRetention: { file: retentionFile },
    },
  };
}

/** The validated deployment topology; consumers inject these values (no cycles). */
export const TOPOLOGY: Topology = loadTopology();

/**
 * @spec #831 C2 (D825): the topology's keys as `topology.json` holds them
 * now, read from disk afresh, for a consumer's reload of its trusted kids
 * while it runs. {@link TOPOLOGY} is the file as it was at startup.
 */
export function readTopologyKeys(): Topology["keys"] {
  return loadTopology().keys;
}

/** The default (pre-env-override) payments resource, from topology.json. */
const DEFAULT_PAYMENTS_RESOURCE = TOPOLOGY.resources.payments;

export const CANONICAL_RESOURCE = process.env.MCP_PAYMENTS_RESOURCE ?? DEFAULT_PAYMENTS_RESOURCE;

/**
 * Legacy mode (#2095): the issuers toward which the demo client sends
 * `mission_intent` without verifying Mission Intent support, where the issuer
 * advertises none of the Mission members the client reads (the reference's
 * default configuration). This is the one place the setting is read:
 * `MISSION_LEGACY_ISSUERS`, issuer identifiers separated by spaces, which
 * replaces topology.json's `legacyIssuers`. It is read at each call. The
 * migration to the Mission Record configuration retires legacy mode.
 */
export function legacyIssuers(
  env: Readonly<Record<string, string | undefined>> = process.env,
): ReadonlySet<string> {
  const listed = env.MISSION_LEGACY_ISSUERS;
  if (listed === undefined) return new Set(TOPOLOGY.legacyIssuers);
  const values = listed.split(/\s+/).filter((value) => value !== "");
  return new Set(issuerIdentifiers("MISSION_LEGACY_ISSUERS", values, "MISSION_LEGACY_ISSUERS"));
}

/**
 * Deployment-owned ESS bytes; the PDP validates the complete statement at
 * boot. @spec runtime#runtime-conformance (#853, D487): under
 * MCP_PAYMENTS_RESOURCE the statement tracks CANONICAL_RESOURCE as
 * {@link templatePaymentsResource} allows, so the statement, Protected
 * Resource Metadata and every consumer read one value. Unset, the bytes are
 * the file's.
 */
export const RUNTIME_SCOPE_CONFIG: unknown = templatePaymentsResource(
  readJson("enforcement-scope.json"),
  DEFAULT_PAYMENTS_RESOURCE,
  CANONICAL_RESOURCE,
);

/**
 * @spec runtime#boundary-identifier-change (#853 review): the statement with
 * the payments resource `from` (the file's value) replaced by `to` (the
 * MCP_PAYMENTS_RESOURCE override), only where that is configuration rather
 * than history.
 *
 * - `mediated_scope.resources` is the statement's current configuration and
 *   is templated.
 * - An `enforcement_boundaries` declaration of one version with no
 *   `replaces` record is initial configuration, and is templated whole: its
 *   boundary, aliases and emitter identities follow `to`.
 * - A declaration with retained history (more than one version, or a
 *   `replaces` record) is authorization history that evidence produced
 *   under it is verified against. It is kept byte for byte, never templated,
 *   and an override is accepted only when the last version already declares
 *   `to` as a boundary; any other override is refused, since following it
 *   would mean rewriting a retained version. A change of identifier is
 *   declared as a new version instead.
 */
export function templatePaymentsResource(statement: unknown, from: string, to: string): unknown {
  if (from === to) return statement;
  const remap = (value: unknown): unknown =>
    value === from
      ? to
      : Array.isArray(value)
        ? value.map(remap)
        : value !== null && typeof value === "object"
          ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, remap(v)]))
          : value;
  const file = "enforcement-scope.json";
  const stmt = asObject(file, statement, "statement");
  const scope = asObject(file, stmt.mediated_scope, "mediated_scope");
  const declared = stmt.enforcement_boundaries;
  let boundaries = declared;
  if (declared !== undefined) {
    const versions = asObject(file, declared, "enforcement_boundaries").versions;
    const list = Array.isArray(versions) ? versions : [];
    const history =
      list.length !== 1 || list.some((v) => v !== null && typeof v === "object" && "replaces" in v);
    if (!history) {
      boundaries = remap(declared);
    } else {
      const last = list[list.length - 1] as { boundaries?: unknown } | undefined;
      const current = Array.isArray(last?.boundaries) ? last.boundaries : [];
      if (
        !current.some(
          (b) =>
            b !== null && typeof b === "object" && (b as { boundary?: unknown }).boundary === to,
        )
      ) {
        throw new ConfigError(
          file,
          `MCP_PAYMENTS_RESOURCE ${to} is not a boundary of the last enforcement_boundaries version; retained versions are never rewritten, so declare the change as a new version`,
        );
      }
    }
  }
  // @spec runtime#resource-contract (#249): a contract declaration names the
  // resource it serves; it follows the override like the mediated resources.
  // The contract documents name their targets symbolically, so their digests
  // never depend on the deployment's URI.
  const extensions = stmt.extensions as Record<string, unknown> | undefined;
  const contracts = Array.isArray(extensions?.resource_contracts)
    ? (extensions.resource_contracts as unknown[]).map((d) =>
        d !== null && typeof d === "object" && !Array.isArray(d)
          ? { ...d, resource: remap((d as { resource?: unknown }).resource) }
          : d,
      )
    : undefined;
  return {
    ...stmt,
    mediated_scope: { ...scope, resources: remap(scope.resources) },
    ...(boundaries !== undefined ? { enforcement_boundaries: boundaries } : {}),
    ...(contracts !== undefined
      ? { extensions: { ...extensions, resource_contracts: contracts } }
      : {}),
  };
}

/**
 * @spec runtime#resource-contract, resource-access#resource-contract (#249,
 * D553): the contract versions the payments resource declares in its
 * Enforcement Scope Statement (`extensions.resource_contracts`), validated at
 * load, digests recomputed over the declared documents. The one trusted
 * source the authorization server (approval-time assembly), the PDP and the
 * PEP (resolution) and the Transaction Authorization Server read.
 */
export const RESOURCE_CONTRACTS: ResourceContractDeclarations = (() => {
  const extensions = asObject("enforcement-scope.json", RUNTIME_SCOPE_CONFIG, "statement")
    .extensions as Record<string, unknown> | undefined;
  try {
    return new ResourceContractDeclarations(extensions?.resource_contracts ?? []);
  } catch (e) {
    throw new ConfigError("enforcement-scope.json", `extensions.${(e as Error).message}`);
  }
})();

/**
 * @spec resource-access#resource-contract (#249, D865): the reference a fresh
 * approval against the intended contract records for `entry`: the current
 * reference of the one declared contract whose resource set contains the
 * entry's and whose current version defines every action it lists, or
 * undefined where none applies. For fixtures that build approved authority,
 * credentials or requests by hand, so they stand under a configuration that
 * requires a reference; derived from the declarations, never hardcoded.
 */
export function currentContractRef(
  entry: { resource: unknown; resource_match?: unknown; actions: readonly string[] },
  contracts: ResourceContractDeclarations = RESOURCE_CONTRACTS,
): ResourceContractRef | undefined {
  const { current } = contracts.forEntry(entry);
  return current.length === 1 ? current[0] : undefined;
}

/**
 * `entry` as a fresh approval against the intended contract records it: with
 * {@link currentContractRef}, where one applies and the entry carries none.
 * An entry no declared contract covers, or one already carrying a
 * reference, is returned unchanged.
 */
export function pinnedToCurrentContract<
  E extends {
    resource: unknown;
    resource_match?: unknown;
    actions: readonly string[];
    resource_contract?: unknown;
  },
>(entry: E, contracts: ResourceContractDeclarations = RESOURCE_CONTRACTS): E {
  if (entry.resource_contract !== undefined) return entry;
  const ref = currentContractRef(entry, contracts);
  return ref === undefined ? entry : { ...entry, resource_contract: ref };
}

/**
 * @spec runtime#resource-contract (#249): the Operation Profile version the
 * current contract declared for `resource` names (its document's
 * `operation_profile`), the version a Transaction Authorization Server
 * registers for that resource so an entry carrying the contract's reference
 * resolves to it; undefined where no contract is declared for it.
 */
export function currentContractProfileVersion(
  resource: string,
  contracts: ResourceContractDeclarations = RESOURCE_CONTRACTS,
): string | undefined {
  const [ref] = contracts.forEntry({ resource, actions: [] }).current;
  return ref === undefined ? undefined : contracts.versionOf(ref)?.version.operation_profile;
}

/**
 * @spec resource-access#resource-contract (#249, D875): `contracts` with each
 * declaration requiring a reference for exactly those of `actions` its
 * supported versions define, everything else unchanged: the configuration on
 * either side of a cutover, for fixtures that need authority approved before
 * it and witnesses that compare the two.
 */
export function contractsRequiring(
  actions: readonly string[],
  contracts: ResourceContractDeclarations = RESOURCE_CONTRACTS,
): ResourceContractDeclarations {
  return new ResourceContractDeclarations(
    contracts.declarations.map((d) => {
      const served = new Set(
        d.versions.filter((v) => v.state !== "retired").flatMap((v) => v.operations),
      );
      return {
        resource: d.resource,
        ...(d.resource_match !== undefined ? { resource_match: d.resource_match } : {}),
        id: d.id,
        requires_reference: actions.filter((a) => served.has(a)),
        versions: d.versions.map((v) => ({
          version: v.version,
          state: v.state,
          digest: v.digest,
          ...(v.retained_until !== undefined ? { retained_until: v.retained_until } : {}),
          ...(v.document !== undefined ? { document: v.document } : {}),
          ...(v.evaluation_context_descriptors !== undefined
            ? { evaluation_context_descriptors: v.evaluation_context_descriptors }
            : {}),
        })),
      };
    }),
  );
}

/**
 * @spec authority-server#mission-join rule 8, authority-server#mapping-contract,
 * resource-access#resource-contract (#1847, D989): one value of a joined
 * credential's scope mapping. Either an action list, a mapping that states no
 * contract, or `{actions, resource_contract}`, a mapping that grants its
 * actions under exactly that contract. A stated reference must be one the
 * declarations configure for `resource`: declared for it, not retired, with
 * its digest, and defining every mapped action. A superseded version past its
 * retention still loads (#249, D1185): the value then authorizes nothing,
 * since retention is enforced at use, against the current clock, so a
 * configuration never stops loading when a retention ends.
 * A scope's contract never changes; a new contract version takes a new,
 * distinguishable scope value, so a credential issued under a mapping that
 * stated none never gains one.
 */
export function parseScopeMappingValue(
  raw: unknown,
  ctx: string,
  resource: string,
  fail: (message: string) => never,
  contracts: ResourceContractDeclarations = RESOURCE_CONTRACTS,
): { actions: string[]; resource_contract?: ResourceContractRef } {
  const actionsOf = (value: unknown, at: string): string[] => {
    if (
      !Array.isArray(value) ||
      value.length === 0 ||
      !value.every((a) => typeof a === "string" && a.length > 0)
    ) {
      fail(`${at} must be a non-empty array of non-empty strings`);
    }
    return [...(value as string[])];
  };
  if (Array.isArray(raw)) return { actions: actionsOf(raw, ctx) };
  if (raw === null || typeof raw !== "object")
    fail(`${ctx} must be an action array or an object naming actions and a resource_contract`);
  const value = raw as Record<string, unknown>;
  for (const member of Object.keys(value)) {
    if (member !== "actions" && member !== "resource_contract")
      fail(`${ctx}.${member} is not a known member`);
  }
  const actions = actionsOf(value.actions, `${ctx}.actions`);
  if (value.resource_contract === undefined)
    fail(`${ctx}.resource_contract is required in the object form`);
  const violation = contracts.declaredViolation({
    resource,
    actions,
    resource_contract: value.resource_contract,
  });
  if (violation !== undefined) fail(`${ctx}.resource_contract: ${violation}`);
  return { actions, resource_contract: value.resource_contract as ResourceContractRef };
}

/**
 * The value `record` holds under `key` as its own property, or undefined: a
 * key a token or a document supplies (a scope value, an issuer) never reaches
 * an inherited member such as `constructor` (#1847).
 */
export function ownValue<T>(record: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

/**
 * A record keyed by strings from a token or a document, with no prototype, so
 * a key such as `__proto__` is stored as an ordinary entry (#1847).
 */
export function keyedRecord<T>(): Record<string, T> {
  return Object.create(null) as Record<string, T>;
}

/** A {@link keyedRecord} holding `entries`, each as an ordinary own entry (#1884). */
export function keyedRecordFrom<T>(entries: Iterable<readonly [string, T]>): Record<string, T> {
  const record = keyedRecord<T>();
  for (const [key, value] of entries) record[key] = value;
  return record;
}

/**
 * @spec authority-server#mission-join rule 8 (bound 1), resource-access#resource-contract
 * (#1847, D989): the authority a credential's scope values confer on
 * `resource` under a scope mapping: one entry per distinct contract
 * reference, the values stating none in an entry of their own. Contracts are
 * never combined, and no entry gains a reference its scope did not state.
 * Undefined where no value maps to an action.
 */
export function scopeMappingEntries(
  values: readonly string[],
  mapping: {
    actions: Readonly<Record<string, readonly string[]>>;
    contracts: Readonly<Record<string, ResourceContractRef>>;
  },
  resource: string,
):
  | Array<{
      type: "mission_resource_access";
      resource: string;
      actions: string[];
      resource_contract?: ResourceContractRef;
    }>
  | undefined {
  const groups = new Map<string, { ref?: ResourceContractRef; actions: Set<string> }>();
  for (const value of values) {
    const actions = ownValue(mapping.actions, value);
    if (!actions) continue;
    const ref = ownValue(mapping.contracts, value);
    const key = ref === undefined ? "" : `${ref.id}|${ref.version}|${ref.digest}`;
    const group = groups.get(key) ?? { ...(ref ? { ref } : {}), actions: new Set<string>() };
    for (const a of actions) group.actions.add(a);
    groups.set(key, group);
  }
  if (groups.size === 0) return undefined;
  return [...groups.values()].map((g) => ({
    type: "mission_resource_access" as const,
    resource,
    actions: [...g.actions],
    ...(g.ref ? { resource_contract: g.ref } : {}),
  }));
}

/**
 * @spec runtime#evaluation-context-binding (#773): the statement's
 * Evaluation-Context Binding claim and declaration, validated at load: every
 * descriptor document hashes to its reference, and a claim names its covered
 * classes, operations and descriptors. The one trusted source the PDP
 * (validation, the echoed condition) and the PEP (capture and reverification)
 * read. Without the statement's claim it covers nothing.
 */
export const EVALUATION_CONTEXT_BINDING: EvaluationContextBindingDeclarations = (() => {
  try {
    return new EvaluationContextBindingDeclarations(RUNTIME_SCOPE_CONFIG);
  } catch (e) {
    throw new ConfigError("enforcement-scope.json", `extensions.${(e as Error).message}`);
  }
})();
/**
 * @spec runtime#resource-contract, runtime#evaluation-context-binding (#249,
 * D1155): the contract versions and the claim agree at load, so no
 * deployment ships a supported version whose descriptors the claim
 * contradicts or does not publish.
 */
try {
  assertContractDescriptors(RESOURCE_CONTRACTS, EVALUATION_CONTEXT_BINDING);
} catch (e) {
  throw new ConfigError("enforcement-scope.json", `extensions.${(e as Error).message}`);
}
const runtimeStateSource = asObject(
  "enforcement-scope.json",
  asObject("enforcement-scope.json", RUNTIME_SCOPE_CONFIG, "statement").state_source,
  "state_source",
);
/** @spec status#as-metadata — same issuer ceiling consumed by the runtime loader. */
export const MISSION_MAX_STALE_SECONDS = runtimeStateSource.mission_max_stale_seconds;
if (
  typeof MISSION_MAX_STALE_SECONDS !== "number" ||
  !Number.isSafeInteger(MISSION_MAX_STALE_SECONDS) ||
  MISSION_MAX_STALE_SECONDS <= 0
) {
  throw new ConfigError(
    "enforcement-scope.json",
    "mission_max_stale_seconds must be a positive integer",
  );
}

/**
 * @spec signals#consumer-behavior (#1896, D1023 ruling 3, D1100): the
 * Signals stream timing the Mission Issuer and its consumer agree
 * (config/signals.json): the heartbeat interval, with the issuer's advertised
 * `mission_max_stale_seconds` above. Signals defines no discovery member for
 * the interval, so this file is the agreement; the strict loader refuses an
 * unknown member and an interval that is not a positive whole number of
 * seconds.
 */
function loadSignalStreamAgreement(): Readonly<{
  heartbeatIntervalSeconds: number;
  maxStaleSeconds: number;
}> {
  const file = "signals.json";
  const root = asObject(file, readJson(file), "signals");
  for (const key of Object.keys(root)) {
    if (key !== "heartbeat_interval_seconds")
      throw new ConfigError(file, `signals has unknown member ${key}`);
  }
  const interval = root.heartbeat_interval_seconds;
  if (typeof interval !== "number" || !Number.isSafeInteger(interval) || interval <= 0) {
    throw new ConfigError(file, "signals.heartbeat_interval_seconds must be a positive integer");
  }
  return Object.freeze({
    heartbeatIntervalSeconds: interval,
    maxStaleSeconds: MISSION_MAX_STALE_SECONDS as number,
  });
}

/** The agreed Signals stream timing (@see loadSignalStreamAgreement). */
export const SIGNAL_STREAM_AGREEMENT = loadSignalStreamAgreement();

export interface SeededUser {
  sub: string;
  name: string;
  email: string;
  roles: string[];
  approves_for: string[];
}

function loadUsers(): SeededUser[] {
  const file = "identity.json";
  return asArray(file, readJson(file), "identity").map((raw, i) => {
    const u = asObject(file, raw, `identity[${i}]`);
    return {
      sub: reqString(file, u, "sub", `identity[${i}]`),
      name: reqString(file, u, "name", `identity[${i}]`),
      email: reqString(file, u, "email", `identity[${i}]`),
      roles: reqStringArray(file, u, "roles", `identity[${i}]`),
      approves_for:
        u.approves_for === undefined
          ? []
          : reqStringArray(file, u, "approves_for", `identity[${i}]`),
    };
  });
}

export const USERS: SeededUser[] = loadUsers();

/** @spec runtime#input-authority-dependency (#830): the identity source's file, re-read without a restart. */
export const IDENTITY_SOURCE_FILE = join(CONFIG_DIR, "identity.json");

/**
 * @spec runtime#input-authority-dependency (#830, D798): the identity
 * source's continuing state for each principal: `status` (`active`,
 * `disabled` or `deprovisioned`; absent, `active`), the clients the principal
 * has withdrawn its delegation from (`withdrawn_delegations`; absent, none),
 * and when the source recorded the latest change (`changed_at`, RFC 3339;
 * absent, unstated). The strict reader refuses an unknown status, a malformed
 * list or instant, and a principal listed twice. The source may be rewritten
 * while the deployment runs: the identity-state resolver re-reads it.
 */
export function parseIdentityState(raw: unknown, file = "identity.json"): IdentityStateRecord[] {
  const seen = new Set<string>();
  return asArray(file, raw, "identity").map((entry, i) => {
    const ctx = `identity[${i}]`;
    const u = asObject(file, entry, ctx);
    const sub = reqString(file, u, "sub", ctx);
    if (seen.has(sub)) throw new ConfigError(file, `${ctx}.sub ${sub} is listed twice`);
    seen.add(sub);
    const status = u.status === undefined ? "active" : u.status;
    if (status !== "active" && status !== "disabled" && status !== "deprovisioned") {
      throw new ConfigError(file, `${ctx}.status must be active, disabled or deprovisioned`);
    }
    const withdrawn =
      u.withdrawn_delegations === undefined
        ? []
        : reqStringArray(file, u, "withdrawn_delegations", ctx);
    const changedAt = u.changed_at;
    if (
      changedAt !== undefined &&
      (typeof changedAt !== "string" || !Number.isFinite(Date.parse(changedAt)))
    ) {
      throw new ConfigError(file, `${ctx}.changed_at must be an RFC 3339 instant`);
    }
    return {
      sub,
      status,
      withdrawn_delegations: withdrawn,
      ...(changedAt !== undefined ? { changed_at: changedAt as string } : {}),
    };
  });
}

/** Read the identity source as JSON, asynchronously; a missing or unreadable file rejects (an unavailable source). */
export async function readIdentitySource(path: string = IDENTITY_SOURCE_FILE): Promise<unknown> {
  return JSON.parse(await readFile(path, "utf8"));
}

/** @spec runtime#input-authority-dependency (#830): the deployment's declared authority dependencies (config/authority-dependencies.json). */
export const AUTHORITY_DEPENDENCIES: readonly AuthorityDependencyDeclaration[] = (() => {
  const file = "authority-dependencies.json";
  try {
    return parseAuthorityDependencyDeclarations(readJson(file));
  } catch (e) {
    if (e instanceof ConfigError) throw e;
    throw new ConfigError(file, (e as Error).message);
  }
})();

export interface VendorSeed {
  id: string;
  name: string;
  status: string;
}

function loadVendors(): VendorSeed[] {
  const file = "seed/vendors.json";
  return asArray(file, readJson(file), "vendors").map((raw, i) => {
    const v = asObject(file, raw, `vendors[${i}]`);
    return {
      id: reqString(file, v, "id", `vendors[${i}]`),
      name: reqString(file, v, "name", `vendors[${i}]`),
      status: reqString(file, v, "status", `vendors[${i}]`),
    };
  });
}

export const VENDORS: VendorSeed[] = loadVendors();

export interface InvoiceSeed {
  id: string;
  vendor_id: string;
  amount: { amount: string; currency: string };
  status: string;
  version: number;
}

function loadInvoices(): InvoiceSeed[] {
  const file = "seed/invoices.json";
  return asArray(file, readJson(file), "invoices").map((raw, i) => {
    const inv = asObject(file, raw, `invoices[${i}]`);
    const amount = asObject(file, inv.amount, `invoices[${i}].amount`);
    const version = inv.version;
    if (typeof version !== "number" || !Number.isInteger(version)) {
      throw new ConfigError(file, `invoices[${i}].version must be an integer`);
    }
    return {
      id: reqString(file, inv, "id", `invoices[${i}]`),
      vendor_id: reqString(file, inv, "vendor_id", `invoices[${i}]`),
      amount: {
        amount: reqString(file, amount, "amount", `invoices[${i}].amount`),
        currency: reqString(file, amount, "currency", `invoices[${i}].amount`),
      },
      status: reqString(file, inv, "status", `invoices[${i}]`),
      version,
    };
  });
}

export const INVOICES: InvoiceSeed[] = loadInvoices();

/** A policy principal under the deployment's own issuer: a subject or an authenticated client (D429). */
export type ResourcePolicyPrincipalSeed = { sub: string } | { client: string };

/**
 * @spec runtime#input-resource-policy (#828, D429): one stored entitlement the
 * development demo grants when it bootstraps its Resource-policy store. A
 * subject (`sub`) holds `authorized_reader` or `authorized_payer`; a client
 * holds `authorized_client`. Each is a principal under the deployment's own
 * issuer (the issuer-local mapping); the grant is on a vendor, every invoice
 * that vendor owns inherits it, and it counts only for a member of the
 * vendor's tenant.
 */
export type ResourcePolicyEntitlementSeed =
  | { sub: string; relation: "authorized_reader" | "authorized_payer"; vendor: string }
  | { client: string; relation: "authorized_client"; vendor: string };

/** One tenant: the vendors it holds and the subjects and clients that are its members (D429). */
export interface ResourcePolicyTenantSeed {
  tenant: string;
  vendors: string[];
  members: ResourcePolicyPrincipalSeed[];
}

export interface ResourcePolicySeed {
  tenants: ResourcePolicyTenantSeed[];
  entitlements: ResourcePolicyEntitlementSeed[];
}

/** Exactly one of `sub` or `client`, as a non-empty string. */
function principalSeed(
  file: string,
  o: Record<string, unknown>,
  ctx: string,
): ResourcePolicyPrincipalSeed {
  const hasSub = "sub" in o;
  if (hasSub === "client" in o)
    throw new ConfigError(file, `${ctx} must name exactly one of sub or client`);
  return hasSub
    ? { sub: reqString(file, o, "sub", ctx) }
    : { client: reqString(file, o, "client", ctx) };
}

function onlyMembers(
  file: string,
  o: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  ctx: string,
): void {
  for (const key of Object.keys(o))
    if (!allowed.has(key)) throw new ConfigError(file, `${ctx} has unknown member ${key}`);
}

const SEED_ROOT_MEMBERS = new Set(["tenants", "entitlements"]);
const TENANT_SEED_MEMBERS = new Set(["tenant", "vendors", "members"]);
const MEMBER_SEED_MEMBERS = new Set(["sub", "client"]);
const ENTITLEMENT_SEED_MEMBERS = new Set(["sub", "client", "relation", "vendor"]);

function loadResourcePolicySeed(): ResourcePolicySeed {
  const file = "seed/resource-policy.json";
  const root = asObject(file, readJson(file), "resource-policy");
  onlyMembers(file, root, SEED_ROOT_MEMBERS, "resource-policy");
  const tenants = asArray(file, root.tenants, "tenants").map((raw, i) => {
    const ctx = `tenants[${i}]`;
    const o = asObject(file, raw, ctx);
    onlyMembers(file, o, TENANT_SEED_MEMBERS, ctx);
    return {
      tenant: reqString(file, o, "tenant", ctx),
      vendors: reqStringArray(file, o, "vendors", ctx),
      members: asArray(file, o.members, `${ctx}.members`).map((m, j) => {
        const mctx = `${ctx}.members[${j}]`;
        const mo = asObject(file, m, mctx);
        onlyMembers(file, mo, MEMBER_SEED_MEMBERS, mctx);
        return principalSeed(file, mo, mctx);
      }),
    };
  });
  const entitlements = asArray(file, root.entitlements, "entitlements").map(
    (raw, i): ResourcePolicyEntitlementSeed => {
      const ctx = `entitlements[${i}]`;
      const e = asObject(file, raw, ctx);
      onlyMembers(file, e, ENTITLEMENT_SEED_MEMBERS, ctx);
      const principal = principalSeed(file, e, ctx);
      const relation = reqString(file, e, "relation", ctx);
      const vendor = reqString(file, e, "vendor", ctx);
      if ("client" in principal) {
        if (relation !== "authorized_client")
          throw new ConfigError(file, `${ctx}.relation must be authorized_client for a client`);
        return { client: principal.client, relation, vendor };
      }
      if (relation !== "authorized_reader" && relation !== "authorized_payer") {
        throw new ConfigError(
          file,
          `${ctx}.relation must be authorized_reader or authorized_payer for a subject`,
        );
      }
      return { sub: principal.sub, relation, vendor };
    },
  );
  return { tenants, entitlements };
}

/** The development demo's stored policy, granted only by an explicit development bootstrap. */
export const RESOURCE_POLICY_SEED: ResourcePolicySeed = loadResourcePolicySeed();

export interface CeilingConstraints {
  max_amount?: { amount: string; currency: string };
  vendors?: string[];
}

/** Minimal JSON value; mirrors @mission/core's JsonValue (demo-data has no dep on it). */
type JsonValue = string | number | boolean | null | JsonValue[] | { [k: string]: JsonValue };

export type CeilingEntry = AuthorityEntry;

/**
 * One catalog-declared action of a catalog service (config/catalog.json,
 * `actions`). `amount_bearing` records what the deployment's own tool for the
 * action does: every request for an amount-bearing action carries an `amount`
 * the PDP can compare against a bound `max_amount`. An action marked
 * `false` never supplies one, so a `max_amount` bound to it is a constraint
 * nothing can satisfy.
 */
export interface CatalogActionSeed {
  id: string;
  amount_bearing: boolean;
  tool_name?: string;
  /**
   * @spec runtime#compound-actions — the phases of a compound action whose
   * crossings share ONE action identifier. Present instead of `tool_name`,
   * never beside it: a service declaring both leaves the phase of a crossing
   * ambiguous, and this loader refuses that configuration rather than picking
   * one ({@link parseCatalogActions}).
   */
  tools?: CatalogActionToolSeed[];
}

/**
 * @spec runtime#compound-actions — one served tool of a compound action, with
 * the phase the deployment's trusted Operation Profile assigns its crossing.
 * The phase is enforcement policy the executing surface owns, so it is
 * declared here and never taken from a request argument.
 */
export interface CatalogActionToolSeed {
  tool_name: string;
  action_phase: ActionPhase;
}

/**
 * The resolved (action, phase) a served tool crosses at, across every catalog
 * service: the trusted Operation Profile's own tool-to-phase mapping, which
 * the enforcement surface's mapping is pinned against.
 */
export interface CatalogToolBinding {
  action: string;
  action_phase?: ActionPhase;
}

/** Validate one catalog service's OPTIONAL `actions` member (shared by the action schema and the catalog loader). */
function parseCatalogActions(
  file: string,
  svc: Record<string, unknown>,
  ctx: string,
): CatalogActionSeed[] | undefined {
  if (svc.actions === undefined) return undefined;
  const seen = new Set<string>();
  return asArray(file, svc.actions, `${ctx}.actions`).map((raw, j) => {
    const a = asObject(file, raw, `${ctx}.actions[${j}]`);
    const actionCtx = `${ctx}.actions[${j}]`;
    const id = reqString(file, a, "id", actionCtx);
    if (typeof a.amount_bearing !== "boolean") {
      throw new ConfigError(file, `${actionCtx}.amount_bearing must be a boolean`);
    }
    if (seen.has(id)) throw new ConfigError(file, `${ctx}.actions declares ${id} twice`);
    seen.add(id);
    // @spec runtime#compound-actions — "Reject ambiguous single-tool/multi-tool
    // configuration": one action declares its served tools in exactly one
    // shape. Both members present would leave two answers to "which tool, at
    // which phase, is this crossing", and the phase MUST be establishable.
    if (a.tool_name !== undefined && a.tools !== undefined) {
      throw new ConfigError(
        file,
        `${actionCtx} declares both tool_name and tools; use exactly one`,
      );
    }
    if (a.tool_name !== undefined) reqString(file, a, "tool_name", actionCtx);
    const tools =
      a.tools === undefined ? undefined : parseCatalogActionTools(file, a.tools, actionCtx);
    return {
      id,
      amount_bearing: a.amount_bearing,
      ...(a.tool_name !== undefined ? { tool_name: a.tool_name as string } : {}),
      ...(tools !== undefined ? { tools } : {}),
    };
  });
}

/**
 * @spec runtime#compound-actions — validate the per-tool phase list.
 *
 * Refused: an empty list (an action declaring `tools` serves at least one), a
 * phase outside the closed four-value vocabulary, and one tool declared twice
 * under the same action, which is the ambiguous phase selection the rule
 * forbids. NOT refused: two tools sharing this action AND this phase. The
 * merged contract binds a permit to a phase, not to a tool, so two legitimate
 * aliases at one phase are indistinguishable to it by design and inventing a
 * uniqueness rule here would reject a conforming deployment.
 */
function parseCatalogActionTools(file: string, raw: unknown, ctx: string): CatalogActionToolSeed[] {
  const entries = asArray(file, raw, `${ctx}.tools`);
  if (entries.length === 0)
    throw new ConfigError(file, `${ctx}.tools must declare at least one tool`);
  const names = new Set<string>();
  return entries.map((entry, k) => {
    const toolCtx = `${ctx}.tools[${k}]`;
    const tool = asObject(file, entry, toolCtx);
    const tool_name = reqString(file, tool, "tool_name", toolCtx);
    const action_phase = reqString(file, tool, "action_phase", toolCtx);
    if (!isActionPhase(action_phase)) {
      throw new ConfigError(
        file,
        `${toolCtx}.action_phase must be one of ${ACTION_PHASES.join(", ")}`,
      );
    }
    if (names.has(tool_name)) {
      throw new ConfigError(
        file,
        `${ctx}.tools declares ${tool_name} twice, leaving its phase ambiguous`,
      );
    }
    names.add(tool_name);
    return { tool_name, action_phase };
  });
}

/**
 * @spec runtime#compound-actions — the served-tool index the trusted Operation
 * Profile is pinned against, keyed by tool name across the whole catalog.
 *
 * One tool name resolving to two different (action, phase) pairs is refused:
 * the phase of that crossing could not be established, and the profile MUST
 * fail closed rather than pick one. An identical repetition collapses.
 */
function loadCatalogToolBindings(): Map<string, CatalogToolBinding> {
  const file = "catalog.json";
  const out = new Map<string, CatalogToolBinding>();
  asArray(file, readJson(file), "catalog").forEach((raw, i) => {
    const svc = asObject(file, raw, `catalog[${i}]`);
    for (const action of parseCatalogActions(file, svc, `catalog[${i}]`) ?? []) {
      const declared: Array<[string, CatalogToolBinding]> = [
        ...(action.tool_name !== undefined
          ? ([[action.tool_name, { action: action.id }]] as Array<[string, CatalogToolBinding]>)
          : []),
        ...(action.tools ?? []).map((t): [string, CatalogToolBinding] => [
          t.tool_name,
          { action: action.id, action_phase: t.action_phase },
        ]),
      ];
      for (const [tool, binding] of declared) {
        const prior = out.get(tool);
        if (
          prior &&
          (prior.action !== binding.action || prior.action_phase !== binding.action_phase)
        ) {
          throw new ConfigError(
            file,
            `tool ${tool} resolves to two different (action, phase) pairs; its crossing's phase is not establishable`,
          );
        }
        out.set(tool, binding);
      }
    }
  });
  return out;
}

/**
 * @spec runtime#compound-actions — the deployment's tool-to-(action, phase)
 * mapping, from the trusted catalog. The enforcement surface's own Operation
 * Profile is pinned against this by a consistency test, so the phase the PDP
 * validates and the phase the executing PEP compares at use come from one
 * declaration.
 */
export const CATALOG_TOOL_BINDINGS: ReadonlyMap<string, CatalogToolBinding> =
  loadCatalogToolBindings();

function loadActionSchema(): Map<string, boolean> {
  const file = "catalog.json";
  const out = new Map<string, boolean>();
  asArray(file, readJson(file), "catalog").forEach((raw, i) => {
    const svc = asObject(file, raw, `catalog[${i}]`);
    for (const action of parseCatalogActions(file, svc, `catalog[${i}]`) ?? []) {
      const prior = out.get(action.id);
      if (prior !== undefined && prior !== action.amount_bearing) {
        throw new ConfigError(file, `catalog declares conflicting amount_bearing for ${action.id}`);
      }
      out.set(action.id, action.amount_bearing);
    }
  });
  return out;
}

/**
 * The deployment's action schema: the SINGLE source of truth for which actions
 * are amount-bearing. Keyed by the namespaced action string (`payments:`,
 * `ledger:`), so it is independent of the resource URI remapping
 * `CATALOG_SERVICES` applies. An action absent from this map carries no claim
 * either way and is not constrained by {@link amountBearingBindingError}: the
 * catalog refuses a binding it MARKS unsatisfiable, never one it has never
 * heard of.
 */
export const ACTION_AMOUNT_BEARING: ReadonlyMap<string, boolean> = loadActionSchema();

/** The catalog's claim for one action: `true`, `false`, or `undefined` (no claim). */
export function isAmountBearingAction(action: string): boolean | undefined {
  return ACTION_AMOUNT_BEARING.get(action);
}

/** The members {@link amountBearingBindingError} reads: an entry's actions and any bound `max_amount`. */
export interface AmountBindingCandidate {
  actions?: readonly string[];
  constraints?: { max_amount?: unknown };
}

/**
 * The shared admission rule for a `max_amount` binding, applied to a
 * configured ceiling entry (load time) and to a client-submitted
 * `authorization_details` entry (PAR intake) alike, so the two gates cannot
 * drift. An entry's constraints bind EVERY action in that entry, so binding
 * `max_amount` alongside an action the catalog marks not amount-bearing
 * declares a cap no request for that action can ever satisfy: the PDP refuses
 * it at every call (fail closed on an unevaluable constraint), which is a
 * modeling fault, not a runtime one. Returns the fault text, or null when the
 * entry is admissible.
 */
export function amountBearingBindingError(
  entry: AmountBindingCandidate,
  lookup: (action: string) => boolean | undefined = isAmountBearingAction,
): string | null {
  if (entry.constraints?.max_amount === undefined) return null;
  for (const action of entry.actions ?? []) {
    if (lookup(action) === false) {
      return `binds max_amount to ${action}, an action the deployment catalog marks not amount-bearing`;
    }
  }
  return null;
}

/** Non-empty tuple keeps `ceiling[0]` defined under noUncheckedIndexedAccess. */
export interface DerivationPolicy {
  policy_version: string;
  ceiling: [CeilingEntry, ...CeilingEntry[]];
  /** @spec mission#derivation-issuance-policy — see {@link LoadedPolicy}. */
  derivation_limit_ceiling: number | null;
  /** @spec mission#mission-record — see {@link LoadedPolicy}. */
  max_mission_lifetime_s: number | null;
}

interface LoadedPolicy {
  policy_version: string;
  ceiling: CeilingEntry[];
  dispatch_prohibited_actions: string[];
  /**
   * @spec mission#derivation-issuance-policy — the deployment's own ceiling on
   * a Mission's effective `derivation_limit`, independent of any client
   * `requested_derivation_limit`. OPTIONAL in policy.json; absent means this
   * deployment imposes none (`null`).
   */
  derivation_limit_ceiling: number | null;
  /**
   * @spec child-delegation#carryover — the Child Mission Carryover capability
   * on-switch. OPTIONAL in policy.json; absent means the deployment does NOT
   * implement carryover, and ordinary cascade remains the default.
   */
  child_mission_carryover: boolean;
  /**
   * @spec child-delegation#carryover — the subtree-size/transaction-budget cap:
   * the maximum rendered rows one carryover plan may carry. OPTIONAL; absent or
   * explicit null means this deployment imposes none. A non-integer, or an
   * integer below 1, is refused at config load. No number is prescribed: it is
   * a deployment choice about how large a subtree it will commit in one
   * transaction.
   */
  carryover_max_rows: number | null;
  /**
   * @spec mission#mission-record — the deployment's own ceiling on a Mission's
   * granted lifetime, in seconds measured from the creation instant,
   * independent of any requested `intent.expires_at`. OPTIONAL in policy.json;
   * absent or `null` means this deployment imposes none, so the effective
   * expiry is bounded only by the requested ceiling and by whatever ceiling the
   * creating surface itself contributes. The reference deployment ships `null`
   * (mirroring `derivation_limit_ceiling`): the demo declares no lifetime
   * ceiling of its own, and the narrowing arm is exercised with an injected
   * ceiling in the kernel tests.
   */
  max_mission_lifetime_s: number | null;
  /**
   * @spec mission#mission-record — "the deployment-declared retention window
   * for the Mission record and its evidence: at least the Mission's lifetime
   * plus a declared post-expiry period". REQUIRED: a deployment that declares
   * no horizon has no floor to hold its evidence retention window to
   * (@spec runtime-evidence#execution-evidence-object), so the loader refuses
   * rather than defaulting one.
   */
  audit_horizon_s: number;
}

/**
 * @spec containment#selector-matching, resource-access#resource-matching
 * (#1264, #1440, #1463, D606): one containment removal, a selector. Its
 * `resource_match` is `exact` when absent and `prefix` only where the rule
 * declares it, so an `exact` service root never becomes a subtree selector.
 * The kernel applies a selector to every approved entry whose resource set
 * overlaps it. A selector the matcher cannot decide (an unrecognized mode, a
 * `prefix` base Resource Access refuses, an empty `actions` list, an unknown
 * member) is refused at load, naming the entry, rather than rebuilt without
 * the member, which would silently narrow what it contains.
 */
function containmentRemoveEntry(file: string, raw: unknown, ctx: string): ContainmentRemoveEntry {
  const e = asObject(file, raw, ctx);
  const violation = containmentSelectorViolation(e);
  if (violation !== undefined) throw new ConfigError(file, `${ctx}: ${violation}`);
  return {
    resource: e.resource as string,
    ...(e.resource_match === "prefix" ? { resource_match: "prefix" as const } : {}),
    ...(e.actions !== undefined ? { actions: [...(e.actions as string[])] } : {}),
  };
}

/**
 * @spec resource-access#resource-access-type, resource-access#subset (#1276,
 * #1440, #1463): a ceiling entry's `resource_match`, kept as written.
 * Derivation, the subset rule, governed removal, the approval floor's
 * classification and containment all pair a ceiling entry, or an entry
 * approved beneath it, with other resources through the shared matcher, so
 * both values Resource Access defines load, beside containment rules too. An
 * unrecognized value, and a `prefix` entry whose `resource` carries a query or
 * names no `//` authority, are refused at load naming the entry
 * ({@link resourceMatchViolation}).
 */
function ceilingResourceMatch(
  file: string,
  e: Record<string, unknown>,
  resource: string,
  ctx: string,
): Pick<AuthorityEntry, "resource_match"> {
  const violation = resourceMatchViolation({ resource, resource_match: e.resource_match });
  if (violation !== undefined) throw new ConfigError(file, `${ctx} ${violation}`);
  return e.resource_match === undefined
    ? {}
    : { resource_match: e.resource_match as "exact" | "prefix" };
}

/**
 * @spec resource-access#entry-validation (#1278, D457): this type does not use
 * the RFC 9396 common `locations` field. A ceiling entry carrying it, whatever
 * its value, is refused at load, naming the entry and the member, rather than
 * rebuilt without it.
 */
function rejectRefusedMember(file: string, e: Record<string, unknown>, ctx: string): void {
  const member = refusedEntryMember(e);
  if (member !== undefined) {
    throw new ConfigError(
      file,
      `${ctx} carries ${member}, which the mission_resource_access type does not use`,
    );
  }
  // @spec mission#subset (#1399, D538): likewise any member outside the
  // supported set, which the member-by-member rebuild below would drop.
  const unsupported = unsupportedEntryMember(e);
  if (unsupported !== undefined) {
    throw new ConfigError(
      file,
      `${ctx} carries ${unsupported}, which is not a supported member of the mission_resource_access type`,
    );
  }
  // @spec resource-access#resource-access-type (D634): likewise a `delegation`
  // member this authorization server does not implement, named here rather
  // than left to isAuthorityEntry's generic refusal.
  const delegationMember = unsupportedDelegationMember(e);
  if (delegationMember !== undefined) {
    throw new ConfigError(
      file,
      `${ctx} carries ${delegationMember}, which is not a supported delegation member`,
    );
  }
  // @spec resource-access#subset (#1377, D538, D684): likewise an action
  // family, unsupported input named here rather than left to isAuthorityEntry.
  const family = unsupportedActionFamily(e);
  if (family !== undefined) {
    throw new ConfigError(
      file,
      `${ctx} carries the action family ${family}, which this authorization server does not support`,
    );
  }
}

/**
 * @spec resource-access#entry-validation (#1310, D480): a ceiling entry's
 * `resource` is one RFC 3986 absolute URI under the shared check, refused at
 * load naming the entry and the value, and otherwise kept as written.
 */
function wellFormedResource(file: string, e: Record<string, unknown>, ctx: string): string {
  const resource = reqString(file, e, "resource", ctx);
  if (!isAbsoluteUri(resource)) {
    throw new ConfigError(
      file,
      `${ctx} has resource ${JSON.stringify(resource)}, which is not an RFC 3986 absolute URI`,
    );
  }
  // @spec resource-access#entry-validation (#1376): nor an http(s) URI carrying userinfo.
  if (carriesHttpUserinfo(resource)) {
    throw new ConfigError(
      file,
      `${ctx} has resource ${JSON.stringify(resource)}, which carries a userinfo subcomponent`,
    );
  }
  return resource;
}

/**
 * @spec resource-access#entry-validation (#1376, #1625): each of a ceiling
 * entry's `actions` is inside the action grammar, refused at load naming the
 * entry and the value, as proposal intake refuses it, rather than loaded as an
 * action no admitted proposal can ever match.
 */
function wellFormedActions(file: string, e: Record<string, unknown>, ctx: string): string[] {
  const actions = reqStringArray(file, e, "actions", ctx);
  const malformed = actionOutsideGrammar({ actions });
  if (malformed !== undefined) {
    throw new ConfigError(
      file,
      `${ctx} has action ${JSON.stringify(malformed)}, which is neither an action identifier nor an action family`,
    );
  }
  return actions;
}

export function parseCeilingEntry(file: string, raw: unknown, ctx: string): AuthorityEntry {
  const e = asObject(file, raw, ctx);
  const type = reqString(file, e, "type", ctx);
  if (type !== "mission_resource_access")
    throw new ConfigError(file, `${ctx} has unsupported authority type`);
  rejectRefusedMember(file, e, ctx);
  const resource = wellFormedResource(file, e, ctx);
  const entry: AuthorityEntry = {
    type,
    resource,
    ...ceilingResourceMatch(file, e, resource, ctx),
    actions: wellFormedActions(file, e, ctx),
    ...(e.constraints !== undefined
      ? {
          constraints: asObject(file, e.constraints, `${ctx}.constraints`) as NonNullable<
            AuthorityEntry["constraints"]
          >,
        }
      : {}),
    ...(e.delegation !== undefined
      ? {
          delegation: asObject(file, e.delegation, `${ctx}.delegation`) as NonNullable<
            AuthorityEntry["delegation"]
          >,
        }
      : {}),
  };
  if (!isAuthorityEntry(entry))
    throw new ConfigError(file, `${ctx} has malformed or unsupported authority`);
  const bindingError = amountBearingBindingError(entry);
  if (bindingError) throw new ConfigError(file, `${ctx} ${bindingError}`);
  return entry;
}

function loadPolicy(): LoadedPolicy {
  const file = "policy.json";
  const root = asObject(file, readJson(file), "policy");
  const ceiling = asArray(file, root.ceiling, "policy.ceiling").map((raw, i) =>
    parseCeilingEntry(file, raw, `policy.ceiling[${i}]`),
  );
  if (ceiling.length === 0) throw new ConfigError(file, "policy.ceiling must be non-empty");
  // @spec mission#derivation-issuance-policy — OPTIONAL; absent or explicit
  // null means this deployment imposes no ceiling of its own.
  const rawCeiling = root.derivation_limit_ceiling;
  let derivationLimitCeiling: number | null = null;
  if (rawCeiling !== undefined && rawCeiling !== null) {
    if (typeof rawCeiling !== "number" || !Number.isInteger(rawCeiling) || rawCeiling < 1) {
      throw new ConfigError(
        file,
        "policy.derivation_limit_ceiling must be an integer >= 1, or null",
      );
    }
    derivationLimitCeiling = rawCeiling;
  }
  // @spec mission#mission-record — OPTIONAL; absent or explicit null means this
  // deployment imposes no lifetime ceiling of its own.
  const rawLifetime = root.max_mission_lifetime_s;
  let maxMissionLifetimeS: number | null = null;
  if (rawLifetime !== undefined && rawLifetime !== null) {
    if (typeof rawLifetime !== "number" || !Number.isInteger(rawLifetime) || rawLifetime < 1) {
      throw new ConfigError(file, "policy.max_mission_lifetime_s must be an integer >= 1, or null");
    }
    maxMissionLifetimeS = rawLifetime;
  }
  // @spec child-delegation#carryover — the capability on-switch. A value that is
  // present and not a boolean is refused at load, never coerced.
  const rawCarryover = root.child_mission_carryover;
  if (rawCarryover !== undefined && typeof rawCarryover !== "boolean") {
    throw new ConfigError(file, "policy.child_mission_carryover must be a boolean");
  }
  // @spec child-delegation#carryover — the plan cap. Absent or null means no
  // cap; anything else must be an integer >= 1.
  const rawMaxRows = root.carryover_max_rows;
  let carryoverMaxRows: number | null = null;
  if (rawMaxRows !== undefined && rawMaxRows !== null) {
    if (typeof rawMaxRows !== "number" || !Number.isInteger(rawMaxRows) || rawMaxRows < 1) {
      throw new ConfigError(file, "policy.carryover_max_rows must be an integer >= 1, or null");
    }
    carryoverMaxRows = rawMaxRows;
  }
  // @spec mission#mission-record — REQUIRED, in seconds. "At least the
  // Mission's lifetime plus a declared post-expiry period": where this
  // deployment declares a lifetime ceiling, a horizon shorter than it could
  // release a record while the Mission it belongs to is still live.
  const rawHorizon = root.audit_horizon_s;
  if (typeof rawHorizon !== "number" || !Number.isInteger(rawHorizon) || rawHorizon < 1) {
    throw new ConfigError(file, "policy.audit_horizon_s must be an integer >= 1 (seconds)");
  }
  if (maxMissionLifetimeS !== null && rawHorizon < maxMissionLifetimeS) {
    throw new ConfigError(
      file,
      "policy.audit_horizon_s must be at least policy.max_mission_lifetime_s",
    );
  }
  return {
    policy_version: reqString(file, root, "policy_version", "policy"),
    ceiling,
    dispatch_prohibited_actions: reqStringArray(
      file,
      root,
      "dispatch_prohibited_actions",
      "policy",
    ),
    derivation_limit_ceiling: derivationLimitCeiling,
    child_mission_carryover: rawCarryover === true,
    carryover_max_rows: carryoverMaxRows,
    max_mission_lifetime_s: maxMissionLifetimeS,
    audit_horizon_s: rawHorizon,
  };
}

const POLICY = loadPolicy();

/**
 * @spec mission#mission-record — this deployment's declared audit horizon, in
 * seconds. The floor under the retention of the Mission record and of the
 * runtime evidence joined to it: the runtime profile requires an evidence
 * retention window no shorter than it
 * (@spec runtime-evidence#execution-evidence-object), and the enforcement
 * scope loader refuses a declared window that is.
 */
export const AUDIT_HORIZON_SECONDS: number = POLICY.audit_horizon_s;

/** Destination-local RAS policy is independent of the originating AS ceiling. */
export const RAS_LOCAL_POLICY = (() => {
  const file = "ras-policy.json";
  const root = asObject(file, readJson(file), "ras-policy");
  const ceiling = asArray(file, root.ceiling, "ras-policy.ceiling").map((raw, i) =>
    parseCeilingEntry(file, raw, `ras-policy.ceiling[${i}]`),
  );
  if (!ceiling.length) throw new ConfigError(file, "ras-policy.ceiling must be non-empty");
  return { policy_version: reqString(file, root, "policy_version", "ras-policy"), ceiling };
})();

/**
 * @spec draft-mcguinness-oauth-mission-child-delegation#carryover — the
 * deployment's Child Mission Carryover configuration, typed and validated at
 * config load (D25). `all_or_nothing` is the reference exclusion policy: any
 * relevant change after rendering requires a fresh render and approval.
 *
 * `no_applicable_external_state` is this deployment's explicit declaration
 * that no external meter or latch applies to a carried child. The reference
 * deployment has no external meter or latch: the meter branch is the deployment
 * seam the foundation ruling left open, so the declaration is what makes a
 * carried derivation budget honest here rather than a claimed distributed
 * atomicity the deployment does not have.
 */
export const CHILD_MISSION_CARRYOVER = {
  enabled: POLICY.child_mission_carryover,
  maxRows: POLICY.carryover_max_rows,
  exclusionPolicy: { mode: "all_or_nothing" } as const,
  noApplicableExternalState: true,
};

/**
 * @spec draft-mcguinness-oauth-mission#per-entry-enforcement (allowed_delegates)
 * @spec draft-mcguinness-oauth-mission-child-delegation#fanout (allowed_child_actors)
 *
 * The AS's actor-type ASSERTION registry: the reference deployment's map from an
 * actor (delegate / child) client identifier to the `sub_profile` the AS asserts
 * for it. A `{ "sub_profile": ... }` matcher is satisfied ONLY against this
 * AS-asserted value, never a request-supplied claim (a self-asserted `sub_profile`
 * MUST NOT satisfy a matcher). An actor absent from this map has no asserted
 * class, so only a `{ "sub": ... }` matcher can admit it. Config-driven (D25);
 * a real deployment resolves this from its client registry / instance attestation.
 */
function loadActorProfiles(): Record<string, string> {
  const file = "actor-profiles.json";
  const root = asObject(file, readJson(file), "actor-profiles");
  const out: Record<string, string> = {};
  for (const [sub, profile] of Object.entries(root)) {
    if (typeof profile !== "string") {
      throw new ConfigError(file, `actor-profiles["${sub}"] must be a string sub_profile`);
    }
    out[sub] = profile;
  }
  return out;
}

/** The AS-asserted actor-type profiles (@see loadActorProfiles). */
export const ACTOR_PROFILES: Readonly<Record<string, string>> = loadActorProfiles();

/**
 * @spec mission#designation (#869, D449): the clients a same-Mission
 * delegation may designate (config/delegation.json). Listing a client is the
 * deployment's statement that no resource server accepts its identifier as
 * an audience; the strict loader refuses unknown members, an empty identifier
 * and a duplicate.
 */
function loadDesignableClients(): readonly string[] {
  const file = "delegation.json";
  const root = asObject(file, readJson(file), "delegation");
  for (const key of Object.keys(root)) {
    if (key !== "designable_clients")
      throw new ConfigError(file, `delegation has unknown member ${key}`);
  }
  const list = root.designable_clients;
  if (!Array.isArray(list))
    throw new ConfigError(file, "delegation.designable_clients must be an array");
  const seen = new Set<string>();
  for (const id of list) {
    if (typeof id !== "string" || id.length === 0) {
      throw new ConfigError(
        file,
        "delegation.designable_clients entries must be non-empty strings",
      );
    }
    if (seen.has(id))
      throw new ConfigError(file, `delegation.designable_clients names ${id} twice`);
    seen.add(id);
  }
  return [...seen];
}

/** The clients a designation may name (@see loadDesignableClients). */
export const DESIGNABLE_CLIENTS: readonly string[] = loadDesignableClients();

/**
 * @spec mission#authority-proposal (#1531, D741): the two sources that make a
 * resource Mission-governed for this AS (config/governed-resources.json).
 * `classification` is the deployment's own classification of a resource,
 * `governed` or `not_governed`. `authenticated_metadata` holds, per resource,
 * the RFC 9728 protected resource metadata member this AS has authenticated
 * (configured here; the reference fetches none). Either source declaring the
 * requirement makes the resource governed; neither can clear the other.
 */
export interface GovernedResourcePolicy {
  classification: Readonly<Record<string, "governed" | "not_governed">>;
  authenticated_metadata: Readonly<Record<string, { mission_required?: boolean }>>;
}

/**
 * The strict loader: unknown members, a resource that is not an absolute
 * URI, a classification other than `governed` or `not_governed`, and a
 * metadata member that is not a boolean are refused.
 */
export function parseGovernedResources(file: string, raw: unknown): GovernedResourcePolicy {
  const root = asObject(file, raw, "governed-resources");
  for (const key of Object.keys(root)) {
    if (key !== "classification" && key !== "authenticated_metadata")
      throw new ConfigError(file, `governed-resources has unknown member ${key}`);
  }
  const absolute = (resource: string, ctx: string): void => {
    if (!URL.canParse(resource))
      throw new ConfigError(file, `${ctx} names ${resource}, which is not an absolute URI`);
  };
  const classification: Record<string, "governed" | "not_governed"> = {};
  const classes = asObject(file, root.classification ?? {}, "governed-resources.classification");
  for (const [resource, value] of Object.entries(classes)) {
    absolute(resource, "governed-resources.classification");
    if (value !== "governed" && value !== "not_governed")
      throw new ConfigError(
        file,
        `governed-resources.classification.${resource} must be governed or not_governed`,
      );
    classification[resource] = value;
  }
  const authenticated_metadata: Record<string, { mission_required?: boolean }> = {};
  const metadata = asObject(
    file,
    root.authenticated_metadata ?? {},
    "governed-resources.authenticated_metadata",
  );
  for (const [resource, raw] of Object.entries(metadata)) {
    absolute(resource, "governed-resources.authenticated_metadata");
    const record = asObject(file, raw, `governed-resources.authenticated_metadata.${resource}`);
    for (const key of Object.keys(record)) {
      if (key !== "mission_required")
        throw new ConfigError(
          file,
          `governed-resources.authenticated_metadata.${resource} has unknown member ${key}`,
        );
    }
    const declared = record.mission_required;
    if (declared !== undefined && typeof declared !== "boolean")
      throw new ConfigError(
        file,
        `governed-resources.authenticated_metadata.${resource}.mission_required must be a boolean`,
      );
    authenticated_metadata[resource] = declared === undefined ? {} : { mission_required: declared };
  }
  return { classification, authenticated_metadata };
}

/** The shipped governed-resource policy (@see parseGovernedResources). */
export const GOVERNED_RESOURCES: GovernedResourcePolicy = parseGovernedResources(
  "governed-resources.json",
  readJson("governed-resources.json"),
);

/**
 * @spec mission-template#prohibited-class — high-consequence actions that no
 * Mission Template dispatch may confer, even within both ceilings. The demo
 * prohibits the irreversible `payments:payment.execute`. The wire PR and the
 * dispatch kernel pass this into `dispatchFromTemplate`.
 */
export const DISPATCH_PROHIBITED_ACTIONS: string[] = POLICY.dispatch_prohibited_actions;

/**
 * @spec runtime#action-approval, mission-template#prohibited-classes (#813):
 * the deployment's action-approval predicate, one declaration both the
 * runtime decision policy and a standing-payment consent disclosure read:
 * the actions whose every execution requires an action-bound approval, and
 * who gives that approval.
 */
export interface ActionApprovalPolicy {
  readonly actions: readonly string[];
  readonly approver: string;
}

export const ACTION_APPROVAL_POLICY: ActionApprovalPolicy = Object.freeze({
  actions: Object.freeze(["payments:remittance.send"]),
  approver: "an Approver on the Access Request Service's approval surface",
});

/**
 * Derivation policy ceiling (@spec mission#authorization-derivation): the
 * AS derives each Authority Set entry as a subset of a proposed entry,
 * bounded by this ceiling. Nothing a client proposes can widen past it. The
 * payments ceiling resource resolves to the (possibly env-overridden)
 * CANONICAL_RESOURCE so it tracks MCP_PAYMENTS_RESOURCE.
 */
export const DERIVATION_POLICY: DerivationPolicy = {
  policy_version: POLICY.policy_version,
  ceiling: POLICY.ceiling.map((e) =>
    e.resource === DEFAULT_PAYMENTS_RESOURCE ? { ...e, resource: CANONICAL_RESOURCE } : e,
  ) as [CeilingEntry, ...CeilingEntry[]],
  derivation_limit_ceiling: POLICY.derivation_limit_ceiling,
  max_mission_lifetime_s: POLICY.max_mission_lifetime_s,
};

/**
 * @spec mission#authorization-derivation (#743, review #745 finding 3) — the
 * live agent loop's OWN authority proposal (demo/src/agent-run.ts), and the
 * SINGLE SOURCE for it: `shipped-config.test.ts` imports this constant rather
 * than a hand-copied duplicate, so the test establishes the invariant it
 * claims (the shipped policy authorizes the proposal the shipped demo
 * actually sends) instead of one that can silently drift from it.
 *
 * Two entries, split along the same money/non-money line the payments
 * ceiling encodes (config/policy.json, `PAYMENTS_RELATIONS` in
 * services/pdp/src/policy.ts): a single entry spanning both would carry
 * `max_amount` onto the read actions too (the derivation kernel's
 * ceiling-absent-inherits-proposal rule takes the proposal's own constraint
 * unchanged when the matched ceiling entry declares none), and a bound
 * `max_amount` with no supplied amount refuses (#733). `list_invoices`
 * supplies none (`needsInvoice: false`, services/mcp-payments/src/pep.ts),
 * so `invoice.list` must derive with NO `max_amount` at all, not merely a
 * large one.
 */
export const DEMO_AGENT_PROPOSAL: CeilingEntry[] = [
  {
    type: "mission_resource_access",
    resource: CANONICAL_RESOURCE,
    actions: ["payments:invoice.read", "payments:invoice.list"],
    constraints: { vendors: ["acme", "globex"] },
  },
  {
    type: "mission_resource_access",
    resource: CANONICAL_RESOURCE,
    actions: ["payments:payment.execute"],
    constraints: {
      max_amount: { amount: "999999.00", currency: "USD" },
      vendors: ["acme", "globex"],
    },
  },
];

export interface ContainmentRemoveEntry {
  resource: string;
  /** `exact` when absent; `prefix` only by declaration (@spec containment#selector-matching). */
  resource_match?: "exact" | "prefix";
  actions?: string[];
}

export interface ContainmentRule {
  rule_id: string;
  event_type: string;
  remove: ContainmentRemoveEntry[];
}

/**
 * @spec containment#containment-policy — the ISSUER-HELD map from a
 * protected-event class to what narrows. Structurally identical to the kernel's
 * ContainmentPolicy; demo-data has no dep on the kernel (it is passed `as never`
 * at the boundary, like DERIVATION_POLICY).
 */
export interface ContainmentPolicy {
  policy_version: string;
  rules: ContainmentRule[];
}

function loadContainmentPolicy(): ContainmentPolicy {
  const file = "containment.json";
  const root = asObject(file, readJson(file), "containment");
  const rules = asArray(file, root.rules, "containment.rules").map((raw, i) => {
    const r = asObject(file, raw, `containment.rules[${i}]`);
    const remove = asArray(file, r.remove, `containment.rules[${i}].remove`).map((rawEntry, j) =>
      containmentRemoveEntry(file, rawEntry, `containment.rules[${i}].remove[${j}]`),
    );
    if (remove.length === 0) {
      throw new ConfigError(file, `containment.rules[${i}].remove must be non-empty`);
    }
    return {
      rule_id: reqString(file, r, "rule_id", `containment.rules[${i}]`),
      event_type: reqString(file, r, "event_type", `containment.rules[${i}]`),
      remove,
    };
  });
  return { policy_version: reqString(file, root, "policy_version", "containment"), rules };
}

const CONTAINMENT_POLICY_RAW = loadContainmentPolicy();

/**
 * @spec containment#containment-policy — the demo issuer-held ContainmentPolicy.
 * A protected `content.tainted_read` event removes the external-communication
 * capability (`payments:remittance.send`). Like DERIVATION_POLICY, the payments
 * resource resolves to the (possibly env-overridden) CANONICAL_RESOURCE so the
 * removal targets the same resource the Mission actually holds. The shipped
 * rule is service-wide, so it declares `resource_match: "prefix"` (#1463): it
 * reaches an entry approved beneath a `prefix` ceiling as well as the service
 * entry itself. The rewrite keeps the declared mode.
 */
export const CONTAINMENT_POLICY: ContainmentPolicy = {
  policy_version: CONTAINMENT_POLICY_RAW.policy_version,
  rules: CONTAINMENT_POLICY_RAW.rules.map((rule) => ({
    ...rule,
    remove: rule.remove.map((entry) =>
      entry.resource === DEFAULT_PAYMENTS_RESOURCE
        ? { ...entry, resource: CANONICAL_RESOURCE }
        : entry,
    ),
  })),
};

/**
 * @spec authority-server#mission-join (#557) — one deployment's MAS Join
 * policy: which resources this deployment governs through the Join, which
 * clients may join as a delegate and how deep, and what an ordinary
 * credential's OAuth scope carries as authority. Policy only: Mission ids are
 * minted per run, so nothing here names a Mission. The delegation edges rule 5
 * evaluates depth against are deployment STATE (`ActorRecords`,
 * `services/mcp-payments/src/actor-records.ts`), appended at runtime, never
 * config.
 */
export interface MasJoinPolicy {
  /**
   * Resource identifiers this deployment routes through a MAS-governed
   * gateway. A resource absent from this list starts no joined route at all,
   * so the Join is opt-in per resource rather than per process.
   */
  governed_resources: string[];
  /**
   * @spec authority-server#mission-join, mission#authority-proposal (#1531,
   * D741): the resource identifier the join route is served under, distinct
   * from every governed resource. A Mission Join joins an ordinary
   * credential, so its route sits behind a resource that is not
   * Mission-governed: the route's metadata names this identifier and does not
   * declare Mission-bound-only acceptance, and the payments enforcement
   * boundary accepts it as an audience alias.
   */
  join_resource: string;
  /**
   * @spec authority-server#mission-join rule 4 — the ENUMERATED delegate
   * ceiling: client id to that delegate's static maximum depth. Rule 4 admits
   * a delegate only from an explicit policy, so an absent client id is a
   * denied join, never a default admission.
   */
  delegates: Record<string, { max_depth: number }>;
  /**
   * @spec authority-server#mission-join rule 8 (bound 1) — what an ordinary
   * credential's own OAuth scope carries: scope value to the actions it
   * authorizes. This models the token AS ISSUED, so the gateway evaluates
   * bound 1 from the credential rather than from client policy.
   */
  scope_actions: Record<string, string[]>;
  /**
   * @spec resource-access#resource-contract (#1847, D989): the contract each
   * contract-stating scope value grants its actions under, from the object
   * form of its `scope_actions` value. A scope value absent here states none.
   */
  scope_contracts: Record<string, ResourceContractRef>;
  /**
   * @spec authority-server#mapping-contract (#818): the mapping contract this
   * deployment's join applies, documented. With `scope_actions` (its scope
   * mapping, the credential-authority adapter) and `delegates` (its delegate
   * policy), it states every member the section lists. Absent, the file
   * declares no contract, and a composition that would mount a join route
   * refuses to start.
   */
  mapping_contract?: MasJoinMappingContract;
}

/**
 * @spec authority-server#mapping-contract (#818): the shared demo join's
 * declared contract. Each mapping member names the one behavior this join
 * implements, so the declaration cannot claim one it does not:
 *
 * - `subject_mapping: "identity"`: the credential's authenticated subject,
 *   qualified by its issuer, is compared with the Mission's `subject` by
 *   byte equality on (`iss`, `sub`); the authorization server that issues the
 *   credential is the Mission Issuer, so the namespaces are one.
 * - `client_mapping: "identity"`: the credential's client identifier is
 *   compared with the Mission's `client_id`, or names a delegate in
 *   `delegates`.
 * - `delegate_entry_rule: "client_id_matchers"`: only an entry with a
 *   `delegation` member is delegable; its `allowed_delegates`, where
 *   present, admits a delegate whose client identifier an exact `sub`
 *   matcher names (a profile matcher admits none), and its `max_depth` is
 *   evaluated against the deployment's actor records.
 * - `instance`: client-instance identity is neither supported nor required.
 * - `audit: "decision_evidence"`: each join decision is recorded in the
 *   PDP's signed Decision Evidence (the acting subject and client, the
 *   joined-view commitment `join_view_id`, or the `mission_binding_failed`
 *   denial); the identity mapping resolves nothing beyond that comparison.
 *   A join request refused before any decision is recorded in the PEP's
 *   signed Refusal Record instead.
 * - `failure: "mission_binding_failed"`.
 */
export interface MasJoinMappingContract {
  contract_id: string;
  /** Bumped with any change to this file's mapping, so the change is detectable. */
  version: number;
  subject_mapping: "identity";
  client_mapping: "identity";
  delegate_entry_rule: "client_id_matchers";
  instance: { supported: false; required: false };
  audit: "decision_evidence";
  failure: "mission_binding_failed";
}

const MAS_JOIN_MEMBERS = new Set([
  "governed_resources",
  "join_resource",
  "delegates",
  "scope_actions",
  "mapping_contract",
]);
const MAS_JOIN_CONTRACT_MEMBERS = new Set([
  "contract_id",
  "version",
  "subject_mapping",
  "client_mapping",
  "delegate_entry_rule",
  "instance",
  "audit",
  "failure",
]);

/** One closed-vocabulary member: the value this join implements, or a refusal naming it. */
function fixedMember<T extends string>(
  file: string,
  o: Record<string, unknown>,
  key: string,
  value: T,
  ctx: string,
): T {
  if (o[key] !== value)
    throw new ConfigError(
      file,
      `${ctx}.${key} must be "${value}", the only ${key} this join implements`,
    );
  return value;
}

function parseMasJoinContract(file: string, raw: unknown): MasJoinMappingContract {
  const ctx = "mas_join.mapping_contract";
  const o = asObject(file, raw, ctx);
  onlyMembers(file, o, MAS_JOIN_CONTRACT_MEMBERS, ctx);
  for (const key of MAS_JOIN_CONTRACT_MEMBERS) {
    if (!Object.hasOwn(o, key)) throw new ConfigError(file, `${ctx} is missing ${key}`);
  }
  const version = reqNumber(file, o, "version", ctx);
  if (!Number.isInteger(version) || version < 1)
    throw new ConfigError(file, `${ctx}.version must be a positive integer`);
  const instance = asObject(file, o.instance, `${ctx}.instance`);
  onlyMembers(file, instance, new Set(["supported", "required"]), `${ctx}.instance`);
  if (instance.supported !== false || instance.required !== false) {
    throw new ConfigError(
      file,
      `${ctx}.instance must be { "supported": false, "required": false }: this join establishes no client instance`,
    );
  }
  return {
    contract_id: reqString(file, o, "contract_id", ctx),
    version,
    subject_mapping: fixedMember(file, o, "subject_mapping", "identity", ctx),
    client_mapping: fixedMember(file, o, "client_mapping", "identity", ctx),
    delegate_entry_rule: fixedMember(file, o, "delegate_entry_rule", "client_id_matchers", ctx),
    instance: { supported: false, required: false },
    audit: fixedMember(file, o, "audit", "decision_evidence", ctx),
    failure: fixedMember(file, o, "failure", "mission_binding_failed", ctx),
  };
}

/** Validate a parsed `config/mas-join.json`: closed members, and a strict mapping contract where one is declared. */
export function parseMasJoinPolicy(raw: unknown): MasJoinPolicy {
  const file = "mas-join.json";
  const root = asObject(file, raw, "mas_join");
  onlyMembers(file, root, MAS_JOIN_MEMBERS, "mas_join");
  const delegatesRaw = asObject(file, root.delegates, "mas_join.delegates");
  // @spec authority-server#mission-join rule 4 (#1884): keyed by client
  // identifiers from configuration, with no prototype.
  const delegates = keyedRecord<{ max_depth: number }>();
  for (const [clientId, raw] of Object.entries(delegatesRaw)) {
    const ctx = `mas_join.delegates.${clientId}`;
    const entry = asObject(file, raw, ctx);
    const maxDepth = reqNumber(file, entry, "max_depth", ctx);
    if (!Number.isInteger(maxDepth) || maxDepth < 0) {
      throw new ConfigError(file, `${ctx}.max_depth must be a non-negative integer`);
    }
    delegates[clientId] = { max_depth: maxDepth };
  }
  const scopeActionsRaw = asObject(file, root.scope_actions, "mas_join.scope_actions");
  const scope_actions = keyedRecord<string[]>();
  const scope_contracts = keyedRecord<ResourceContractRef>();
  for (const [scope, value] of Object.entries(scopeActionsRaw)) {
    // @spec resource-access#resource-contract (#1847, D989): the bound this
    // route computes names the payments resource.
    const mapped = parseScopeMappingValue(
      value,
      `mas_join.scope_actions.${scope}`,
      CANONICAL_RESOURCE,
      (message) => {
        throw new ConfigError(file, message);
      },
    );
    scope_actions[scope] = mapped.actions;
    if (mapped.resource_contract) scope_contracts[scope] = mapped.resource_contract;
  }
  const governed_resources = reqStringArray(file, root, "governed_resources", "mas_join");
  const join_resource = reqString(file, root, "join_resource", "mas_join");
  if (!URL.canParse(join_resource))
    throw new ConfigError(file, "mas_join.join_resource must be an absolute URI");
  if (governed_resources.includes(join_resource)) {
    throw new ConfigError(file, "mas_join.join_resource must differ from every governed resource");
  }
  return {
    governed_resources,
    join_resource,
    delegates,
    scope_actions,
    scope_contracts,
    ...(root.mapping_contract !== undefined
      ? { mapping_contract: parseMasJoinContract(file, root.mapping_contract) }
      : {}),
  };
}

function loadMasJoin(): MasJoinPolicy {
  return parseMasJoinPolicy(readJson("mas-join.json"));
}

const MAS_JOIN_RAW = loadMasJoin();

/**
 * @spec authority-server#mission-join (#557) — the validated MAS Join policy.
 * `governed_resources` resolves the payments entry to the (possibly
 * env-overridden) CANONICAL_RESOURCE, like CONTAINMENT_POLICY and
 * CATALOG_SERVICES, so the governed route tracks MCP_PAYMENTS_RESOURCE.
 */
export const MAS_JOIN: MasJoinPolicy = {
  ...MAS_JOIN_RAW,
  governed_resources: MAS_JOIN_RAW.governed_resources.map((r) =>
    r === DEFAULT_PAYMENTS_RESOURCE ? CANONICAL_RESOURCE : r,
  ),
};

/**
 * @spec containment#protected-events, status signed event-source profile — a
 * trusted protected-event source, as seeded in config. `source` is the source
 * IDENTITY a report's payload claims; `event_types` is the set of protected-event
 * types this source is trusted to report; `key` is its static signing-key
 * descriptor. Following the config-driven-stack convention (D25: kids static in
 * config, KEYS GENERATED PER BOOT), only the kid+alg live in config; the ES256
 * keypair is generated at boot by {@link seedTrustedSources}. `advisory` marks a
 * LOW-TRUST source (a harness-forwarded egress reporter): its reports are
 * advisory, and the PEP/PDP remain the backstop.
 */
export interface TrustedSourceSeed {
  source: string;
  event_types: string[];
  key: { kid: string; alg: string };
  advisory: boolean;
}

/** A trusted source with a per-boot keypair (public verify half + private sign half). */
export interface SeededTrustedSource {
  source: string;
  event_types: string[];
  kid: string;
  alg: string;
  advisory: boolean;
  /** Public JWK the issuer verifies incoming reports against. */
  publicJwk: Record<string, unknown>;
  /** Private JWK the demo/test sender signs a protected-event report with. */
  privateJwk: Record<string, unknown>;
}

function loadTrustedSources(): TrustedSourceSeed[] {
  const file = "containment.json";
  const root = asObject(file, readJson(file), "containment");
  // Absent-means-none: a policy with no `sources` seeds an empty registry, so a
  // deployment that does not ingest protected events is unaffected.
  if (root.sources === undefined) return [];
  return asArray(file, root.sources, "containment.sources").map((raw, i) => {
    const s = asObject(file, raw, `containment.sources[${i}]`);
    const key = asObject(file, s.key, `containment.sources[${i}].key`);
    const advisory = s.advisory;
    if (advisory !== undefined && typeof advisory !== "boolean") {
      throw new ConfigError(file, `containment.sources[${i}].advisory must be a boolean`);
    }
    return {
      source: reqString(file, s, "source", `containment.sources[${i}]`),
      event_types: reqStringArray(file, s, "event_types", `containment.sources[${i}]`),
      key: {
        kid: reqString(file, key, "kid", `containment.sources[${i}].key`),
        alg: reqString(file, key, "alg", `containment.sources[${i}].key`),
      },
      advisory: advisory ?? false,
    };
  });
}

const TRUSTED_SOURCE_SEEDS = loadTrustedSources();

/**
 * @spec containment#protected-events — the trusted-source registry with a
 * FRESH keypair per source per boot (D25: nothing deterministic across
 * restarts). Mirrors {@link buildSeededClient}: config carries only kid+alg, the
 * ES256 keypair is generated here, and both halves are returned (the issuer
 * trusts the public half; the demo/test sender signs with the private half).
 */
export async function seedTrustedSources(): Promise<SeededTrustedSource[]> {
  return Promise.all(
    TRUSTED_SOURCE_SEEDS.map(async (seed) => {
      const { publicKey, privateKey } = await generateKeyPair(seed.key.alg, { extractable: true });
      const pub = await exportJWK(publicKey);
      const priv = await exportJWK(privateKey);
      pub.kid = seed.key.kid;
      priv.kid = seed.key.kid;
      pub.alg = seed.key.alg;
      priv.alg = seed.key.alg;
      pub.use = "sig";
      return {
        source: seed.source,
        event_types: seed.event_types,
        kid: seed.key.kid,
        alg: seed.key.alg,
        advisory: seed.advisory,
        publicJwk: pub as Record<string, unknown>,
        privateJwk: priv as Record<string, unknown>,
      };
    }),
  );
}

/**
 * @spec mission-template — a demo Mission Template descriptor (the wire PR and
 * the demo seed one instance of it). Shaped as `createTemplate`'s input; the AS
 * assembly supplies the runtime `issuer` and calls `createTemplate`.
 */
export interface DemoTemplateInput {
  template_version: string;
  issuer: string;
  approver: { iss: string; sub: string };
  ceiling: CeilingEntry[];
  /** The Dispatch Policy the human consents to, by `id` and `version` (@spec approval-governance#activation-policy-commitment). */
  dispatch_policy: { id: string; version: string };
  dispatchers: string[];
  /** `allowed_recipients`: independent Subject and Agent lists. */
  recipients: { subjects: Array<{ iss: string; sub: string }>; agents: string[] };
  per_instance_lifetime_s: number;
  max_active: number;
  rate_per_min: number;
  /** `review_cadence`: seconds an approval stands before Dispatch stops (@spec mission-template#template-consent). */
  review_cadence_s: number;
  approval_event_id: string;
  expires_at: string;
}

/** The demo templates' `review_cadence`: a 30-day human review cycle. */
export const DEMO_TEMPLATE_REVIEW_CADENCE_S = 30 * 24 * 60 * 60;

/**
 * @spec mission-template. The demo READ-ONLY reconciliation template reads
 * invoices and reports, and executes nothing. Its ceiling is built from DERIVATION_POLICY
 * by keeping only the read/list actions and the ceiling constraints verbatim
 * while DROPPING delegation, so every template entry is entry-wise within the
 * policy ceiling (a dispatched instance cannot widen past either).
 * Issuer-parameterized because the AS issuer is a runtime value (exported like
 * the demo clients).
 *
 * @spec mission-template#prohibited-classes (#1710, D877): the ceiling also
 * leaves out every action in the configured dispatch-prohibited set, so no
 * Dispatch of this template grants one. That drops the vendor read (external
 * communication) and the ledger reads (cross-domain, served by the RAS). A
 * run that needs them is an ordinary Mission a human approves, not a Dispatch.
 */
export function demoReconciliationTemplate(issuer: string): DemoTemplateInput {
  const prohibited = new Set(DISPATCH_PROHIBITED_ACTIONS);
  const isReadOnly = (a: string) =>
    (a.endsWith(".read") || a.endsWith(".list")) && !prohibited.has(a);
  const ceiling: CeilingEntry[] = DERIVATION_POLICY.ceiling
    .map((e) => {
      const entry: CeilingEntry = {
        type: e.type,
        resource: e.resource,
        actions: e.actions.filter(isReadOnly),
      };
      if (e.constraints) entry.constraints = e.constraints;
      // delegation deliberately dropped: a read-only reconciliation template
      // never re-delegates, and dropping it keeps the entry within policy.
      // #743 — the constraints carry verbatim onto a NARROWED action list, so
      // the same admission rule applies to what this projection produces: a
      // template entry never binds `max_amount` to an action the catalog marks
      // not amount-bearing, whatever the source entry looked like.
      if (entry.actions.length > 0) {
        const bindingError = amountBearingBindingError(entry);
        if (bindingError) {
          throw new ConfigError("policy.json", `demoReconciliationTemplate ${bindingError}`);
        }
      }
      return entry;
    })
    .filter((e) => e.actions.length > 0);
  return {
    template_version: "demo-reconciliation-1",
    issuer,
    // The consenting human of record (an approver-role user).
    approver: { iss: issuer, sub: "bob" },
    ceiling,
    dispatch_policy: { id: "read-only-reconciliation", version: "1" },
    // The orchestrator dispatches; the invoice sub-agent receives, acting for
    // the consenting human (the established Subject of every instance).
    dispatchers: ["ap-agent"],
    recipients: { subjects: [{ iss: issuer, sub: "bob" }], agents: ["subagent-invoice-extractor"] },
    per_instance_lifetime_s: 900,
    max_active: 5,
    rate_per_min: 30,
    review_cadence_s: DEMO_TEMPLATE_REVIEW_CADENCE_S,
    approval_event_id: "tmpl-approval-demo-reconciliation",
    expires_at: "2099-01-01T00:00:00Z",
  };
}

/** Per-instance lifetime (seconds) of the AAM nightly-reconciliation Task Template. */
export const AAM_RECONCILIATION_LIFETIME_S = 900;

/**
 * The AAM nightly-reconciliation Task Template ceiling: the read-only
 * reconciliation actions PLUS the single external-communication capability
 * (payments:remittance.send), built from the derivation policy so every entry
 * stays entry-wise within it: keep read/list actions and remittance.send, copy
 * constraints verbatim, drop delegation. Consenting to this ceiling does NOT
 * mean a Dispatch may instantiate remittance.send: the prohibited-class rule
 * blocks that regardless of ceiling membership (@spec mission-template#prohibited-classes).
 */
export function aamReconciliationCeiling(): CeilingEntry[] {
  const keep = (a: string) =>
    a.endsWith(".read") || a.endsWith(".list") || a === "payments:remittance.send";
  return DERIVATION_POLICY.ceiling
    .map((e) => {
      const entry: CeilingEntry = {
        type: e.type,
        resource: e.resource,
        actions: e.actions.filter(keep),
      };
      if (e.constraints) entry.constraints = e.constraints;
      return entry;
    })
    .filter((e) => e.actions.length > 0);
}

/**
 * The AAM nightly-reconciliation Task Template body (consent once), shared by
 * the terminal exhibit and the authorization-server test so the two cannot
 * drift (@spec mission-template#the-mission-template). The scheduler
 * dispatches; the reconciliation sub-agent receives, acting for the template's
 * one listed Subject, Alice. Bob, an approver-role user who approves for her,
 * consents (Governance D37, D1498): the ceiling carries `remittance.send`, so
 * the consent is write-bearing and needs a distinct Approver.
 */
export function aamReconciliationTemplate(
  issuer: string,
  approvalEventId: string,
): DemoTemplateInput {
  return {
    template_version: "aam-nightly-reconciliation-1",
    issuer,
    approver: { iss: issuer, sub: "bob" },
    ceiling: aamReconciliationCeiling(),
    dispatch_policy: { id: "aam-nightly-reconciliation", version: "1" },
    dispatchers: ["ap-agent"],
    recipients: {
      subjects: [{ iss: issuer, sub: "alice" }],
      agents: ["subagent-invoice-extractor"],
    },
    per_instance_lifetime_s: AAM_RECONCILIATION_LIFETIME_S,
    max_active: 5,
    rate_per_min: 30,
    review_cadence_s: DEMO_TEMPLATE_REVIEW_CADENCE_S,
    approval_event_id: approvalEventId,
    expires_at: "2099-01-01T00:00:00Z",
  };
}

/**
 * @spec approval-governance#activation-policy-commitment — the demo deployment's Dispatch
 * Policies: the exact snapshot the Mission Issuer holds and evaluates for each,
 * by policy id. A template commits the named policy's `digest` at consent, and
 * Dispatch refuses once the snapshot no longer matches it. Each policy here
 * dispatches only single-Agent templates, so its snapshot names no `select_agent`.
 */
export const DEMO_DISPATCH_POLICIES: Readonly<
  Record<string, { version: string; content_type: string; content: string }>
> = {
  "read-only-reconciliation": {
    version: "1",
    content_type: "application/json",
    content: JSON.stringify({
      id: "read-only-reconciliation",
      version: "1",
      dispatch: "instantiate within the template ceiling for the listed Subject and single Agent",
    }),
  },
  "aam-nightly-reconciliation": {
    version: "1",
    content_type: "application/json",
    content: JSON.stringify({
      id: "aam-nightly-reconciliation",
      version: "1",
      dispatch: "nightly scheduled reconciliation for the listed Subject and single Agent",
    }),
  },
};

/**
 * @spec mission-template#standing-payment-exception, metering#aggregate-bounds
 * (#813, #816, D830, D1122 draft enablement, D1143): the shared demo
 * composition's standing-payment configuration, `config/standing-payment.json`,
 * one reviewed configuration producing both declarations. Its Dispatch
 * Policies designate the standing payment; each snapshot's exact bytes are the
 * compact JSON of the file's `content` object. Its `budget_metering`
 * declaration is what the composition adds to its Enforcement Scope
 * Statement; each budget names its committed policies by `id` and `version`,
 * and the composition computes each `digest` as its issuer does. A `digest`
 * the file does carry is an operator pin, which the composition compares with
 * the digest it computes and never drops.
 */
export interface StandingPaymentDeployment {
  dispatch_policies: Readonly<
    Record<string, { version: string; content_type: string; content: string }>
  >;
  budget_metering: Record<string, unknown> & {
    budgets: Array<
      Record<string, unknown> & {
        policies: Array<{ id: string; version: string; digest?: string }>;
      }
    >;
  };
}

const STANDING_PAYMENT_ROOT_MEMBERS = new Set(["dispatch_policies", "budget_metering"]);
const STANDING_PAYMENT_POLICY_MEMBERS = new Set(["version", "content_type", "content"]);
const STANDING_PAYMENT_REF_MEMBERS = new Set(["id", "version", "digest"]);

/**
 * Load {@link StandingPaymentDeployment} from `config/standing-payment.json`.
 * Only the composition that enables standing-payment dispatch calls it, when
 * it is composed (D1143): no other deployment reads or requires the file. A
 * missing or unparsable file, a missing or unknown member, an empty policy or
 * budget list, or a policy reference that is not `{id, version}` with an
 * optional `digest` is a {@link ConfigError}; the authorization server and the
 * PDP refuse a declaration they cannot run.
 */
export function loadStandingPaymentDeployment(): StandingPaymentDeployment {
  const file = "standing-payment.json";
  const raw = asObject(file, readJson(file), "file");
  onlyMembers(file, raw, STANDING_PAYMENT_ROOT_MEMBERS, "file");
  const policies = asObject(file, raw.dispatch_policies, "dispatch_policies");
  if (Object.keys(policies).length === 0) {
    throw new ConfigError(file, "dispatch_policies must name at least one Dispatch Policy");
  }
  const dispatch_policies: Record<
    string,
    { version: string; content_type: string; content: string }
  > = {};
  for (const [id, entry] of Object.entries(policies)) {
    const at = `dispatch_policies.${id}`;
    const p = asObject(file, entry, at);
    onlyMembers(file, p, STANDING_PAYMENT_POLICY_MEMBERS, at);
    const content_type = reqString(file, p, "content_type", at);
    if (content_type !== "application/json") {
      throw new ConfigError(file, `${at}.content_type must be application/json`);
    }
    dispatch_policies[id] = {
      version: reqString(file, p, "version", at),
      content_type,
      content: JSON.stringify(asObject(file, p.content, `${at}.content`)),
    };
  }
  const declared = asObject(file, raw.budget_metering, "budget_metering");
  const listed = asArray(file, declared.budgets, "budget_metering.budgets");
  if (listed.length === 0) {
    throw new ConfigError(file, "budget_metering.budgets must declare at least one budget");
  }
  const budgets = listed.map((b, i) => {
    const budget = asObject(file, b, `budget_metering.budgets[${i}]`);
    const named = asArray(file, budget.policies, `budget_metering.budgets[${i}].policies`);
    if (named.length === 0) {
      throw new ConfigError(
        file,
        `budget_metering.budgets[${i}].policies must name at least one Dispatch Policy`,
      );
    }
    const refs = named.map((r, j) => {
      const at = `budget_metering.budgets[${i}].policies[${j}]`;
      const ref = asObject(file, r, at);
      onlyMembers(file, ref, STANDING_PAYMENT_REF_MEMBERS, at);
      return {
        id: reqString(file, ref, "id", at),
        version: reqString(file, ref, "version", at),
        ...(ref.digest !== undefined ? { digest: reqString(file, ref, "digest", at) } : {}),
      };
    });
    return { ...budget, policies: refs };
  });
  return { dispatch_policies, budget_metering: { ...declared, budgets } };
}

export interface SeededClient {
  metadata: Record<string, unknown>;
  privateJwk: Record<string, unknown>;
}

interface ClientSeed {
  client_id: string;
  client_name: string;
  grant_types: string[];
  response_types: string[];
  redirect_uris: string[];
  token_endpoint_auth_method: string;
  token_endpoint_auth_signing_alg: string;
  scope?: string;
  authorization_details_types: string[];
  /**
   * @spec mission#downgrade-by-omission — the per-client Mission-governance
   * registration flag: the AS rejects a bare authorization_details request (no
   * mission_intent) from a client registered with `mission_governed: true`.
   */
  mission_governed?: boolean;
  key: { kid: string; alg: string };
}

function loadClients(): [ClientSeed, ...ClientSeed[]] {
  const file = "clients.json";
  const clients = asArray(file, readJson(file), "clients").map((raw, i) => {
    const c = asObject(file, raw, `clients[${i}]`);
    const key = asObject(file, c.key, `clients[${i}].key`);
    return {
      client_id: reqString(file, c, "client_id", `clients[${i}]`),
      client_name: reqString(file, c, "client_name", `clients[${i}]`),
      grant_types: reqStringArray(file, c, "grant_types", `clients[${i}]`),
      response_types: reqStringArray(file, c, "response_types", `clients[${i}]`),
      redirect_uris: reqStringArray(file, c, "redirect_uris", `clients[${i}]`),
      token_endpoint_auth_method: reqString(file, c, "token_endpoint_auth_method", `clients[${i}]`),
      token_endpoint_auth_signing_alg: reqString(
        file,
        c,
        "token_endpoint_auth_signing_alg",
        `clients[${i}]`,
      ),
      // @spec mission#scope-projection — OPTIONAL: the OIDC scope values the
      // client may request. Authority is `authorization_details`, never a
      // registered resource scope.
      ...(c.scope !== undefined ? { scope: reqString(file, c, "scope", `clients[${i}]`) } : {}),
      authorization_details_types: reqStringArray(
        file,
        c,
        "authorization_details_types",
        `clients[${i}]`,
      ),
      ...(c.mission_governed !== undefined
        ? { mission_governed: reqBoolean(file, c, "mission_governed", `clients[${i}]`) }
        : {}),
      key: {
        kid: reqString(file, key, "kid", `clients[${i}].key`),
        alg: reqString(file, key, "alg", `clients[${i}].key`),
      },
    };
  });
  if (clients.length === 0) throw new ConfigError(file, "clients must be non-empty");
  return clients as [ClientSeed, ...ClientSeed[]];
}

const CLIENTS = loadClients();

/**
 * @spec mission#authority-sources, mission#mission-record — one GOVERNED
 * ORGANIZATIONAL POLICY: the authenticated governance state an `organizational`
 * authority source draws on. `ceiling` is the policy's own authority (what an
 * organizational Mission's derived Authority Set MUST lie within), and
 * `authority` names the governance authority the commitment is domain-separated
 * by.
 */
export interface GovernedPolicy {
  id: string;
  version: string;
  authority: string;
  ceiling: CeilingEntry[];
  /**
   * The commitment over this policy document, COMPUTED AT LOAD with the family
   * anchor idiom. It is never read from the wire: an `organizational` Mission
   * commits this value, and a later edit to the policy changes the digest, so
   * drift refuses at the next approval or drawdown.
   */
  digest: string;
}

/**
 * @spec mission#subset (issue #784) — the OTHER typed ceiling
 * loader, serving `governed-policy.json` and `authority-sources.json`. Runs
 * the SAME two admission gates {@link parseCeilingEntry} runs for
 * `policy.json`/`ras-policy.json`: {@link isAuthorityEntry} (a `constraints`
 * key outside {@link SUPPORTED_CONSTRAINT_KEYS} is refused rather than
 * silently carried into derivation and then dropped there) and
 * {@link amountBearingBindingError} (#743, a `max_amount` bound to an action
 * the catalog marks not amount-bearing). Before this fix neither gate ran
 * here, so a governed or authority-source ceiling could ship an unsupported
 * constraint or an unsatisfiable amount binding undetected.
 */
function loadCeilingEntries(file: string, raw: unknown, ctx: string): CeilingEntry[] {
  return asArray(file, raw, ctx).map((item, i) => {
    const e = asObject(file, item, `${ctx}[${i}]`);
    const type = reqString(file, e, "type", `${ctx}[${i}]`);
    if (type !== "mission_resource_access")
      throw new ConfigError(file, `${ctx}[${i}] has unsupported authority type`);
    rejectRefusedMember(file, e, `${ctx}[${i}]`);
    const resource = wellFormedResource(file, e, `${ctx}[${i}]`);
    const entry: CeilingEntry = {
      type,
      resource,
      ...ceilingResourceMatch(file, e, resource, `${ctx}[${i}]`),
      actions: wellFormedActions(file, e, `${ctx}[${i}]`),
    };
    if (e.constraints !== undefined) {
      entry.constraints = asObject(
        file,
        e.constraints,
        `${ctx}[${i}].constraints`,
      ) as CeilingConstraints;
    }
    if (e.delegation !== undefined) {
      entry.delegation = asObject(file, e.delegation, `${ctx}[${i}].delegation`) as NonNullable<
        CeilingEntry["delegation"]
      >;
    }
    if (!isAuthorityEntry(entry))
      throw new ConfigError(file, `${ctx}[${i}] has malformed or unsupported authority`);
    const bindingError = amountBearingBindingError(entry);
    if (bindingError) throw new ConfigError(file, `${ctx}[${i}] ${bindingError}`);
    return entry;
  });
}

function loadGovernedPolicies(): GovernedPolicy[] {
  const file = "governed-policy.json";
  const seen = new Set<string>();
  return asArray(file, readJson(file), "governed-policy").map((raw, i) => {
    const ctx = `governed-policy[${i}]`;
    const p = asObject(file, raw, ctx);
    const id = reqString(file, p, "id", ctx);
    const version = reqString(file, p, "version", ctx);
    const authority = reqString(file, p, "authority", ctx);
    const ceiling = loadCeilingEntries(file, p.ceiling, `${ctx}.ceiling`);
    if (ceiling.length === 0) throw new ConfigError(file, `${ctx}.ceiling must be non-empty`);
    const key = `${id}:${version}`;
    if (seen.has(key)) throw new ConfigError(file, `${ctx}: duplicate policy '${key}'`);
    seen.add(key);
    return {
      id,
      version,
      authority,
      ceiling,
      // The family anchor idiom, domain-separated by the GOVERNANCE AUTHORITY
      // rather than by the AS issuer: the same governed policy has the same
      // commitment whichever AS instance loads it.
      digest: computeAnchor(GOVERNED_POLICY_TYP, authority, {
        id,
        version,
        ceiling,
      } as unknown as JsonValue),
    };
  });
}

/** The validated governed organizational policies (@see loadGovernedPolicies). */
export const GOVERNED_POLICIES: GovernedPolicy[] = loadGovernedPolicies();

/**
 * @spec mission#authority-sources, mission#approval-event — one trusted
 * authority-source declaration. The AS establishes a Mission's REQUIRED
 * `authority_source` from THIS and from nothing a client sends.
 */
export interface AuthoritySourceSeed {
  id: string;
  type: "user_delegated" | "service_owned" | "organizational";
  clients: string[];
  /** OPTIONAL Subject selector (#827); absent selects every Subject of `clients`. */
  subjects?: string[];
  /** REQUIRED and non-empty: gate 2 has no vacuous form (@see loadAuthoritySources). */
  activators: string[];
  ceiling: CeilingEntry[];
  principals?: string[];
  policy?: { id: string; version: string; digest: string };
}

export interface AuthoritySourceCatalogSeed {
  entries: AuthoritySourceSeed[];
  humanPrincipals: string[];
}

const AUTHORITY_SOURCE_TYPES = ["user_delegated", "service_owned", "organizational"];

/**
 * Load + validate config/authority-sources.json. FAIL CLOSED on the
 * discriminator (@spec mission#mission-record: an AS never approves a Mission
 * whose authority source it does not recognize): an unrecognized `type` is
 * refused at load, never widened, and `activators` is
 * REQUIRED and non-empty, so gate 2 has no vacuous form. `ceiling` accepts the
 * literal string "deployment" to mean the deployment's own derivation ceiling
 * (the user-delegated case, where the source's authority is the deployment's);
 * an `organizational` source takes its ceiling from the governed policy it
 * references, never from a second copy here. `subjects` (OPTIONAL, #827)
 * selects which Subjects of `clients` the source applies to; whether two
 * sources overlap is the kernel's catalog validation, run at construction.
 */
function loadAuthoritySources(): AuthoritySourceCatalogSeed {
  const file = "authority-sources.json";
  const root = asObject(file, readJson(file), "authority-sources");
  const humanPrincipals = reqStringArray(file, root, "human_principals", "authority-sources");
  const entries = asArray(file, root.sources, "authority-sources.sources").map((raw, i) => {
    const ctx = `authority-sources.sources[${i}]`;
    const e = asObject(file, raw, ctx);
    const id = reqString(file, e, "id", ctx);
    const type = reqString(file, e, "type", ctx);
    if (!AUTHORITY_SOURCE_TYPES.includes(type)) {
      throw new ConfigError(file, `${ctx}.type '${type}' is not a recognized authority source`);
    }
    const clients = reqStringArray(file, e, "clients", ctx);
    const subjects =
      e.subjects === undefined ? undefined : reqStringArray(file, e, "subjects", ctx);
    if (subjects && subjects.length === 0) {
      throw new ConfigError(file, `${ctx}.subjects, when present, must be non-empty`);
    }
    const activators = reqStringArray(file, e, "activators", ctx);
    if (activators.length === 0) {
      throw new ConfigError(
        file,
        `${ctx}.activators is empty for source '${id}': a source naming no Approver who may activate it is a source nobody may activate`,
      );
    }
    const principals =
      e.principals === undefined ? undefined : reqStringArray(file, e, "principals", ctx);
    if (type !== "user_delegated" && (!principals || principals.length === 0)) {
      throw new ConfigError(
        file,
        `${ctx}.principals is required for ${type}: the principals this deployment recognizes as resource owners in their own right`,
      );
    }
    if (type === "organizational") {
      if (e.ceiling !== undefined) {
        throw new ConfigError(file, `${ctx}.ceiling is the governed policy's, not a second copy`);
      }
      const ref = asObject(file, e.policy, `${ctx}.policy`);
      const policyId = reqString(file, ref, "id", `${ctx}.policy`);
      const policyVersion = reqString(file, ref, "version", `${ctx}.policy`);
      const governed = GOVERNED_POLICIES.find(
        (g) => g.id === policyId && g.version === policyVersion,
      );
      if (!governed) {
        throw new ConfigError(
          file,
          `${ctx}.policy '${policyId}' version '${policyVersion}' resolves to no governed policy`,
        );
      }
      return {
        id,
        type,
        clients,
        ...(subjects ? { subjects } : {}),
        activators,
        ceiling: governed.ceiling,
        principals: principals as string[],
        policy: { id: governed.id, version: governed.version, digest: governed.digest },
      } as AuthoritySourceSeed;
    }
    if (e.policy !== undefined) {
      throw new ConfigError(file, `${ctx}.policy is absent outside organizational`);
    }
    const ceiling =
      e.ceiling === "deployment"
        ? POLICY.ceiling
        : loadCeilingEntries(file, e.ceiling, `${ctx}.ceiling`);
    if (ceiling.length === 0) throw new ConfigError(file, `${ctx}.ceiling must be non-empty`);
    return {
      id,
      type,
      clients,
      ...(subjects ? { subjects } : {}),
      activators,
      ceiling,
      ...(principals ? { principals } : {}),
    } as AuthoritySourceSeed;
  });
  if (entries.length === 0) {
    throw new ConfigError(file, "authority-sources.sources must be non-empty");
  }
  return { entries, humanPrincipals };
}

/**
 * @spec mission#authority-sources — the deployment's trusted authority-source
 * catalog. The payments ceiling resource tracks CANONICAL_RESOURCE exactly as
 * DERIVATION_POLICY's does, so a source ceiling and the derivation ceiling
 * compare on the same resource identifier.
 */
export const AUTHORITY_SOURCES: AuthoritySourceCatalogSeed = (() => {
  const loaded = loadAuthoritySources();
  return {
    humanPrincipals: loaded.humanPrincipals,
    entries: loaded.entries.map((entry) => ({
      ...entry,
      ceiling: entry.ceiling.map((c) =>
        c.resource === DEFAULT_PAYMENTS_RESOURCE ? { ...c, resource: CANONICAL_RESOURCE } : c,
      ),
    })),
  };
})();

/**
 * @spec mission#caller-authorization-and-minimization — one registered RFC 7662
 * introspection principal (a protected-resource caller): its stable
 * identifier, its shared secret (dev-grade; a production deployment uses real
 * client authentication), the audiences it is authorized to introspect, and
 * its explicit disclosure privileges ("provenance" -> `proposal_hash`,
 * "status_list" -> the Status List reference). The audience decision is
 * derived from this registration, never from a caller-supplied value.
 */
export interface IntrospectionPrincipal {
  principal_id: string;
  secret: string;
  audiences: string[];
  disclose: string[];
  /**
   * @spec mission#caller-authorization-and-minimization (cleanup, issue #541)
   * — OPTIONAL deployment mapping from an OAuth `aud`/resource-indicator
   * value this principal is registered for to the Authority Set `resource`
   * identifier(s) it corresponds to. An OAuth audience need not be byte-equal
   * to a RAR `resource` (the core explicitly allows a deployment's own
   * mapping); an audience absent from this map defaults to IDENTITY (itself).
   */
  audience_resources?: Record<string, string[]>;
}

/** Load + validate config/introspection.json (registered introspection principals). */
function loadIntrospectionPrincipals(): IntrospectionPrincipal[] {
  const file = "introspection.json";
  const arr = asArray(file, readJson(file), "introspection");
  return arr.map((raw, i) => {
    const obj = asObject(file, raw, `introspection[${i}]`);
    const ctx = `introspection[${i}]`;
    const audienceResources = optStringArrayMap(file, obj, "audience_resources", ctx);
    return {
      principal_id: reqString(file, obj, "principal_id", ctx),
      secret: reqString(file, obj, "secret", ctx),
      audiences: reqStringArray(file, obj, "audiences", ctx),
      disclose: reqStringArray(file, obj, "disclose", ctx),
      ...(audienceResources ? { audience_resources: audienceResources } : {}),
    };
  });
}

/** The validated introspection principals (@see loadIntrospectionPrincipals). */
export const INTROSPECTION_PRINCIPALS: IntrospectionPrincipal[] = loadIntrospectionPrincipals();

/**
 * @spec mission#scope-projection — load + validate config/scope-projection.json,
 * the authenticated out-of-band scope-projection mapping (step 2): per
 * audience, a `version` and the target's enforcement `mode`, and for a
 * `scope_only` target the rights and independently enforced controls each
 * `scope` value stands for. Parsed STRICTLY: a duplicated member name is an
 * ambiguous mapping and refuses at load, as does any unknown member. The
 * payments audience (and any rights naming it) resolves to the possibly
 * env-overridden CANONICAL_RESOURCE, like the ceiling and catalog.
 */
export function loadScopeProjection(
  text: string = readText("scope-projection.json"),
): ScopeProjectionMapping {
  const file = "scope-projection.json";
  let raw: unknown;
  try {
    raw = parseStrictJson(text);
  } catch (e) {
    if (e instanceof DuplicateMemberError)
      throw new ConfigError(file, `ambiguous mapping: ${e.message}`);
    throw new ConfigError(file, `invalid JSON: ${(e as Error).message}`);
  }
  let mapping: ScopeProjectionMapping;
  try {
    mapping = parseScopeProjectionMapping(raw);
  } catch (e) {
    if (e instanceof ScopeProjectionMappingError) throw new ConfigError(file, e.message);
    throw e;
  }
  const remap = (uri: string) => (uri === DEFAULT_PAYMENTS_RESOURCE ? CANONICAL_RESOURCE : uri);
  const audiences: ScopeProjectionMapping["audiences"] = {};
  for (const [aud, m] of Object.entries(mapping.audiences)) {
    const key = remap(aud);
    if (audiences[key])
      throw new ConfigError(file, `ambiguous mapping: two entries for audience ${key}`);
    audiences[key] =
      m.mode === "scope_only" || m.mode === "mixed"
        ? {
            ...m,
            scopes: Object.fromEntries(
              Object.entries(m.scopes).map(([name, v]) => [
                name,
                { ...v, rights: { ...v.rights, resource: remap(v.rights.resource) } },
              ]),
            ),
          }
        : m;
  }
  return { audiences };
}

/** The validated shipped scope-projection mapping (@see loadScopeProjection). */
export const SCOPE_PROJECTION: ScopeProjectionMapping = loadScopeProjection();

/**
 * @spec resource-access#qualified-narrowing, mission#transformation-capabilities
 * (#1377, D1025): the transformation capabilities this authorization server
 * declares per supported type. `declared` holds each type's
 * `mission_transformation_capabilities` value, emitted in its metadata entry
 * and stated in deployment documentation; `narrowing` is the
 * `mission_resource_access` declaration as this server resolves it, which
 * every narrowing site applies.
 */
export interface TransformationCapabilities {
  declared: Readonly<Record<string, Readonly<Record<string, JsonValue>>>>;
  narrowing: NarrowingDeclaration;
  /** `delegation` declared `true` for `mission_resource_access`; absent or `false` is undeclared. */
  delegation: boolean;
  /** `projection` declared `true` for `mission_resource_access`; absent or `false` is undeclared. */
  projection: boolean;
}

const CAPABILITY_MEMBERS: readonly string[] = ["narrowing", "delegation", "projection"];

function isJsonObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * Load and validate `transformation-capabilities.json`. The server never
 * declares a value it cannot validate itself, so a qualified `narrowing` value
 * naming a missing, malformed or mismatched narrowing domain document refuses
 * to start, where a reader of another server's carrier would treat it as
 * `false` (Resource Access); so does a domain listing a `constraints` key or
 * member this implementation does not implement ("An authorization server
 * MUST NOT declare a qualified value whose domain lists a `constraints` key
 * whose subset and intersection rules it does not implement"). Each domain
 * document is read, under this directory, from a path `narrowing_domains`
 * lists.
 */
export function loadTransformationCapabilities(
  text: string = readText("transformation-capabilities.json"),
  readDomain: (path: string) => string = readText,
): TransformationCapabilities {
  const file = "transformation-capabilities.json";
  let raw: unknown;
  try {
    raw = parseStrictJson(text);
  } catch (e) {
    throw new ConfigError(file, `invalid JSON: ${(e as Error).message}`);
  }
  if (!isJsonObject(raw)) throw new ConfigError(file, "must be a JSON object");
  const extra = Object.keys(raw).find(
    (k) => !["$comment", "types", "narrowing_domains"].includes(k),
  );
  if (extra !== undefined) throw new ConfigError(file, `unknown member ${extra}`);
  const domains = new Map<string, unknown>();
  for (const path of asArray(file, raw.narrowing_domains ?? [], "narrowing_domains")) {
    if (typeof path !== "string") throw new ConfigError(file, "narrowing_domains lists paths");
    let doc: unknown;
    try {
      doc = parseStrictJson(readDomain(path));
    } catch (e) {
      if (e instanceof ConfigError) throw e;
      throw new ConfigError(path, `invalid JSON: ${(e as Error).message}`);
    }
    const id = isJsonObject(doc) ? doc.id : undefined;
    if (typeof id !== "string")
      throw new ConfigError(path, "a narrowing domain document names its id");
    if (domains.has(id)) throw new ConfigError(file, `two narrowing domain documents name ${id}`);
    domains.set(id, doc);
  }
  const types = raw.types ?? {};
  if (!isJsonObject(types)) throw new ConfigError(file, "types must be an object keyed by type");
  const declared: Record<string, Record<string, JsonValue>> = {};
  let narrowing: NarrowingDeclaration = NARROWING_UNDECLARED;
  let delegation = false;
  let projection = false;
  for (const [type, value] of Object.entries(types)) {
    if (type !== "mission_resource_access") {
      throw new ConfigError(file, `${type} is not a supported authorization_details type`);
    }
    if (!isJsonObject(value)) throw new ConfigError(file, `${type} must be an object`);
    const unknownMember = Object.keys(value).find((k) => !CAPABILITY_MEMBERS.includes(k));
    if (unknownMember !== undefined)
      throw new ConfigError(file, `${type} carries no capability ${unknownMember}`);
    for (const member of ["delegation", "projection"]) {
      if (value[member] !== undefined && typeof value[member] !== "boolean") {
        throw new ConfigError(file, `${type}.${member} must be a boolean`);
      }
    }
    const resolved = resolveNarrowing(value.narrowing, (id) => domains.get(id));
    if (resolved?.fault !== undefined)
      throw new ConfigError(file, `${type}.narrowing: ${resolved.fault}`);
    if (resolved?.declaration.kind === "domain") {
      const claim = unimplementedDomainClaim(resolved.declaration.domain);
      if (claim !== undefined) throw new ConfigError(file, `${type}.narrowing: ${claim}`);
    }
    if (resolved) narrowing = resolved.declaration;
    delegation = value.delegation === true;
    projection = value.projection === true;
    declared[type] = structuredClone(value) as Record<string, JsonValue>;
  }
  return { declared, narrowing, delegation, projection };
}

/** The validated shipped transformation capabilities (@see loadTransformationCapabilities). */
export const TRANSFORMATION_CAPABILITIES: TransformationCapabilities =
  loadTransformationCapabilities();

/**
 * @spec mission#approval-authentication (#826, D425) — an action class of the
 * approval-authentication floor's classification: the runtime's action
 * classes, plus `privileged_administration`, the binding's third high-risk
 * kind, which no shipped action carries.
 */
export const APPROVAL_FLOOR_ACTION_CLASSES = [
  "non_consequential",
  "consequential_read",
  "consequential_write",
  "irreversible_action",
  "external_commitment",
  "privileged_administration",
] as const;
export type ApprovalFloorActionClass = (typeof APPROVAL_FLOOR_ACTION_CLASSES)[number];

/**
 * @spec mission#approval-authentication (#2032): the binding's fourth
 * high-risk class, a cumulative consumption bound. It is carried in the
 * Mission Intent, never by an action, so a floor's `applies_to` may name it
 * but the classification may not give it to an action.
 */
export const CONSUMPTION_BOUND_CLASS = "consumption_bound" as const;
/** A class a floor's `applies_to` may name: every action class, and the consumption bound. */
export type ApprovalFloorClass = ApprovalFloorActionClass | typeof CONSUMPTION_BOUND_CLASS;

/** One published floor: the classes that invoke it, and what satisfies it. */
export interface ApprovalFloor {
  id: string;
  applies_to: ApprovalFloorClass[];
  /** The only approval surface whose achieved context can satisfy it. */
  approval_surface: "browser";
  /** Accepted achieved `acr` values, by exact match; no ordering among them. */
  accepted_acr: string[];
  /** The longest time since the Approver authenticated that still satisfies it. */
  max_authentication_age_seconds: number;
}

/** The AS-owned class of each action of one authority type at one resource. */
export interface ApprovalFloorClassification {
  type: string;
  resource: string;
  /**
   * @spec mission-template#prohibited-classes (#1710, D877): whether
   * authority at this resource is cross-domain, served by another trust
   * domain's authorization server. Every action classified here then
   * satisfies the cross-domain prohibited predicate. Absent means not
   * cross-domain; the shipped file states it on every classification.
   */
  cross_domain?: boolean;
  actions: Record<string, ApprovalFloorActionClass>;
  /**
   * @spec mission-template#prohibited-classes, progressive#fresh-approval,
   * mission#other-types (D1497): the declared class of an entry of this
   * type at this resource that names no action, `actions` absent or empty,
   * which RFC 9396 Section 2.2 lets another type define. Never for
   * `mission_resource_access`, whose entries are classified per action.
   */
  entry_class?: ApprovalFloorActionClass;
}

/**
 * @spec mission#approval-authentication (#826, D425) — the published
 * approval-authentication floor: its deployment scope, the floors, and the
 * AS-owned classification of every action the AS can admit. Nothing a client
 * sends classifies authority.
 */
export interface ApprovalFloorPolicy {
  policy_id: string;
  deployment_scope: string;
  floors: ApprovalFloor[];
  classification: ApprovalFloorClassification[];
}

/**
 * Load + validate config/approval-floor.json. Parsed strictly: a duplicated
 * member, an unknown member, an unknown action class, an empty floor, a
 * non-boolean `cross_domain`, a second classification for one type and
 * resource, empty `actions` with no `entry_class`, or an `entry_class` for
 * `mission_resource_access` refuses at load. The
 * payments resource resolves to the possibly env-overridden
 * CANONICAL_RESOURCE, like the ceiling.
 */
export function loadApprovalFloor(
  text: string = readText("approval-floor.json"),
): ApprovalFloorPolicy {
  const file = "approval-floor.json";
  let raw: unknown;
  try {
    raw = parseStrictJson(text);
  } catch (e) {
    if (e instanceof DuplicateMemberError)
      throw new ConfigError(file, `ambiguous policy: ${e.message}`);
    throw new ConfigError(file, `invalid JSON: ${(e as Error).message}`);
  }
  const only = (obj: Record<string, unknown>, keys: readonly string[], ctx: string) => {
    for (const k of Object.keys(obj)) {
      if (!keys.includes(k)) throw new ConfigError(file, `${ctx} has unknown member ${k}`);
    }
  };
  const isClass = (v: unknown): v is ApprovalFloorActionClass =>
    typeof v === "string" && (APPROVAL_FLOOR_ACTION_CLASSES as readonly string[]).includes(v);
  const root = asObject(file, raw, "approval-floor");
  only(root, ["policy_id", "deployment_scope", "floors", "classification"], "approval-floor");
  const floorIds = new Set<string>();
  const floors = asArray(file, root.floors, "floors").map((rawFloor, i) => {
    const ctx = `floors[${i}]`;
    const f = asObject(file, rawFloor, ctx);
    only(
      f,
      ["id", "applies_to", "approval_surface", "accepted_acr", "max_authentication_age_seconds"],
      ctx,
    );
    const id = reqString(file, f, "id", ctx);
    if (floorIds.has(id)) throw new ConfigError(file, `${ctx}.id ${id} is not unique`);
    floorIds.add(id);
    const appliesTo = reqStringArray(file, f, "applies_to", ctx);
    if (
      appliesTo.length === 0 ||
      !appliesTo.every((c) => isClass(c) || c === CONSUMPTION_BOUND_CLASS)
    ) {
      throw new ConfigError(
        file,
        `${ctx}.applies_to must name one or more known action classes or ${CONSUMPTION_BOUND_CLASS}`,
      );
    }
    const acr = reqStringArray(file, f, "accepted_acr", ctx);
    if (acr.length === 0 || acr.some((a) => a.length === 0) || new Set(acr).size !== acr.length) {
      throw new ConfigError(file, `${ctx}.accepted_acr must be distinct non-empty strings`);
    }
    const age = reqNumber(file, f, "max_authentication_age_seconds", ctx);
    if (!Number.isSafeInteger(age) || age <= 0) {
      throw new ConfigError(
        file,
        `${ctx}.max_authentication_age_seconds must be a positive integer`,
      );
    }
    return {
      id,
      applies_to: appliesTo as ApprovalFloorClass[],
      approval_surface: reqEnum(file, f, "approval_surface", ctx, ["browser"] as const),
      accepted_acr: acr,
      max_authentication_age_seconds: age,
    };
  });
  if (floors.length === 0) throw new ConfigError(file, "floors must be non-empty");
  return {
    policy_id: reqString(file, root, "policy_id", "approval-floor"),
    deployment_scope: reqString(file, root, "deployment_scope", "approval-floor"),
    floors,
    classification: parseApprovalFloorClassification(root.classification, file),
  };
}

/**
 * @spec mission#approval-authentication (D1498): validate an approval floor's
 * `classification` list strictly, as {@link loadApprovalFloor} does, so a rule
 * recording only the classification its write test reads is validated alike.
 */
export function parseApprovalFloorClassification(
  raw: unknown,
  file = "approval-floor.json",
): ApprovalFloorClassification[] {
  const only = (obj: Record<string, unknown>, keys: readonly string[], ctx: string) => {
    for (const k of Object.keys(obj)) {
      if (!keys.includes(k)) throw new ConfigError(file, `${ctx} has unknown member ${k}`);
    }
  };
  const isClass = (v: unknown): v is ApprovalFloorActionClass =>
    typeof v === "string" && (APPROVAL_FLOOR_ACTION_CLASSES as readonly string[]).includes(v);
  const remap = (uri: string) => (uri === DEFAULT_PAYMENTS_RESOURCE ? CANONICAL_RESOURCE : uri);
  const seen = new Set<string>();
  return asArray(file, raw, "classification").map((rawEntry, i) => {
    const ctx = `classification[${i}]`;
    const e = asObject(file, rawEntry, ctx);
    only(e, ["type", "resource", "cross_domain", "actions", "entry_class"], ctx);
    const type = reqString(file, e, "type", ctx);
    const resource = remap(reqString(file, e, "resource", ctx));
    if (Object.hasOwn(e, "cross_domain") && typeof e.cross_domain !== "boolean") {
      throw new ConfigError(file, `${ctx}.cross_domain must be a boolean`);
    }
    const key = JSON.stringify([type, resource]);
    if (seen.has(key))
      throw new ConfigError(file, `${ctx} classifies ${type} at ${resource} a second time`);
    seen.add(key);
    // @spec mission#other-types (D1497): another type's entry naming no action
    // takes the class declared for its type at its resource; an operation-based
    // entry is classified per action, so it declares none.
    const declared = Object.hasOwn(e, "entry_class");
    if (declared && !isClass(e.entry_class))
      throw new ConfigError(file, `${ctx}.entry_class is not a known action class`);
    if (declared && type === "mission_resource_access")
      throw new ConfigError(file, `${ctx}.entry_class is not declared for mission_resource_access`);
    const actions =
      declared && e.actions === undefined ? {} : asObject(file, e.actions, `${ctx}.actions`);
    if (!declared && Object.keys(actions).length === 0)
      throw new ConfigError(file, `${ctx}.actions must be non-empty`);
    for (const [action, cls] of Object.entries(actions)) {
      if (!isClass(cls))
        throw new ConfigError(file, `${ctx}.actions.${action} is not a known action class`);
    }
    return {
      type,
      resource,
      ...(typeof e.cross_domain === "boolean" ? { cross_domain: e.cross_domain } : {}),
      actions: actions as Record<string, ApprovalFloorActionClass>,
      ...(declared ? { entry_class: e.entry_class as ApprovalFloorActionClass } : {}),
    };
  });
}

/** The validated shipped approval-authentication floor (@see loadApprovalFloor). */
export const APPROVAL_FLOOR: ApprovalFloorPolicy = loadApprovalFloor();

/** One drawdown policy the Progressive section publishes: its identity and what its snapshot states. */
export interface PublishedDrawdownPolicy {
  id: string;
  version: string;
  max_added_actions: number;
  ceiling_review_cadence_s: number;
  retire_undrawn_actions?: string[];
}

/**
 * @spec progressive#drawdown-bounds, progressive#fresh-approval,
 * progressive#ceiling-review (#1017): the Progressive section of the Mission
 * Deployment Profile.
 */
export interface ProgressiveProfile {
  chain_rate_bound: { max_drawdowns: number; window_seconds: number };
  action_classes: Record<string, ApprovalFloorActionClass>;
  external_communication_actions: string[];
  beyond_ceiling: "fresh_approval" | "refuse";
  drawdown_policies: PublishedDrawdownPolicy[];
}

const PROGRESSIVE_MEMBERS = new Set([
  "chain_rate_bound",
  "action_classes",
  "external_communication_actions",
  "beyond_ceiling",
  "drawdown_policies",
]);
const PUBLISHED_POLICY_MEMBERS = new Set([
  "id",
  "version",
  "max_added_actions",
  "ceiling_review_cadence_s",
  "retire_undrawn_actions",
]);

/**
 * Load `progressive.json`, refusing an unknown member, an unknown action
 * class, a non-positive bound or cadence, a duplicate policy identity and a
 * malformed retirement list.
 */
export function loadProgressiveProfile(
  raw: unknown = readJson("progressive.json"),
): ProgressiveProfile {
  const file = "progressive.json";
  const root = asObject(file, raw, "progressive");
  onlyMembers(file, root, PROGRESSIVE_MEMBERS, "progressive");
  const positive = (v: unknown, ctx: string): number => {
    if (!Number.isSafeInteger(v) || (v as number) <= 0)
      throw new ConfigError(file, `${ctx} must be a positive integer`);
    return v as number;
  };
  const rate = asObject(file, root.chain_rate_bound, "chain_rate_bound");
  onlyMembers(file, rate, new Set(["max_drawdowns", "window_seconds"]), "chain_rate_bound");
  const classes = asObject(file, root.action_classes, "action_classes");
  const actionClasses: Record<string, ApprovalFloorActionClass> = {};
  for (const [action, cls] of Object.entries(classes)) {
    if (
      typeof cls !== "string" ||
      !(APPROVAL_FLOOR_ACTION_CLASSES as readonly string[]).includes(cls)
    ) {
      throw new ConfigError(file, `action_classes["${action}"] has unknown class ${String(cls)}`);
    }
    actionClasses[action] = cls as ApprovalFloorActionClass;
  }
  const external = root.external_communication_actions;
  if (!Array.isArray(external) || !external.every((a) => typeof a === "string")) {
    throw new ConfigError(
      file,
      "external_communication_actions must be an array of action identifiers",
    );
  }
  if (root.beyond_ceiling !== "fresh_approval" && root.beyond_ceiling !== "refuse") {
    throw new ConfigError(file, "beyond_ceiling must be fresh_approval or refuse");
  }
  if (!Array.isArray(root.drawdown_policies) || root.drawdown_policies.length === 0) {
    throw new ConfigError(file, "drawdown_policies must be a non-empty array");
  }
  const seen = new Set<string>();
  const policies = root.drawdown_policies.map((p, i) => {
    const o = asObject(file, p, `drawdown_policies[${i}]`);
    onlyMembers(file, o, PUBLISHED_POLICY_MEMBERS, `drawdown_policies[${i}]`);
    const id = reqString(file, o, "id", `drawdown_policies[${i}]`);
    const version = reqString(file, o, "version", `drawdown_policies[${i}]`);
    if (seen.has(id)) throw new ConfigError(file, `drawdown_policies has a second policy ${id}`);
    seen.add(id);
    const retire = o.retire_undrawn_actions;
    if (
      retire !== undefined &&
      (!Array.isArray(retire) || !retire.every((a) => typeof a === "string"))
    ) {
      throw new ConfigError(
        file,
        `drawdown_policies[${i}].retire_undrawn_actions must be an array of action identifiers`,
      );
    }
    return {
      id,
      version,
      max_added_actions: positive(o.max_added_actions, `drawdown_policies[${i}].max_added_actions`),
      ceiling_review_cadence_s: positive(
        o.ceiling_review_cadence_s,
        `drawdown_policies[${i}].ceiling_review_cadence_s`,
      ),
      ...(retire !== undefined ? { retire_undrawn_actions: retire as string[] } : {}),
    };
  });
  return {
    chain_rate_bound: {
      max_drawdowns: positive(rate.max_drawdowns, "chain_rate_bound.max_drawdowns"),
      window_seconds: positive(rate.window_seconds, "chain_rate_bound.window_seconds"),
    },
    action_classes: actionClasses,
    external_communication_actions: external as string[],
    beyond_ceiling: root.beyond_ceiling,
    drawdown_policies: policies,
  };
}

/** The validated Progressive section of the Mission Deployment Profile (@see loadProgressiveProfile). */
export const PROGRESSIVE_PROFILE: ProgressiveProfile = loadProgressiveProfile();

/** Build a confidential client (private_key_jwt) from a seed: fresh key per boot (D25). */
async function buildSeededClient(client: ClientSeed): Promise<SeededClient> {
  const { publicKey, privateKey } = await generateKeyPair(client.key.alg, { extractable: true });
  const pub = await exportJWK(publicKey);
  const priv = await exportJWK(privateKey);
  pub.kid = client.key.kid;
  priv.kid = client.key.kid;
  pub.alg = client.key.alg;
  return {
    metadata: {
      client_id: client.client_id,
      client_name: client.client_name,
      grant_types: client.grant_types,
      response_types: client.response_types,
      redirect_uris: client.redirect_uris,
      token_endpoint_auth_method: client.token_endpoint_auth_method,
      token_endpoint_auth_signing_alg: client.token_endpoint_auth_signing_alg,
      jwks: { keys: [pub] },
      ...(client.scope !== undefined ? { scope: client.scope } : {}),
      authorization_details_types: client.authorization_details_types,
      ...(client.mission_governed !== undefined
        ? { mission_governed: client.mission_governed }
        : {}),
    },
    privateJwk: priv as Record<string, unknown>,
  };
}

/** The agent's confidential client: private_key_jwt + separate DPoP key (D38). */
export async function seedAgentClient(): Promise<SeededClient> {
  return buildSeededClient(CLIENTS[0]);
}

/**
 * @spec child-delegation#child-client-identity — the child-actor OAuth client that
 * redeems the child-bound RFC 7523 JWT authorization grant AS ITSELF at /token.
 * Resolved by client_id (never by positional index) so appending it to
 * clients.json is order-independent.
 */
export async function seedChildClient(): Promise<SeededClient> {
  const seed = CLIENTS.find((c) => c.client_id === "subagent-invoice-extractor");
  if (!seed) {
    throw new ConfigError("clients.json", "child client 'subagent-invoice-extractor' not found");
  }
  return buildSeededClient(seed);
}

/**
 * @spec mission#downgrade-by-omission — the demo client registered
 * Mission-governed (`mission_governed: true`): the AS rejects its bare
 * authorization_details requests (no mission_intent), so a governed client
 * cannot strip the Intent from its submission to obtain ungoverned tokens.
 */
export async function seedGovernedClient(): Promise<SeededClient> {
  const seed = CLIENTS.find((c) => c.client_id === "governed-agent");
  if (!seed) {
    throw new ConfigError("clients.json", "governed client 'governed-agent' not found");
  }
  return buildSeededClient(seed);
}

/**
 * @spec mission#authority-sources: the agent that acts for its own workload
 * principal: the one client of the shipped `service_owned` source, whose
 * Missions record the workload principal `agt_ledger_reconciler` as Subject.
 * The client and the Subject are separate identities, each established on its
 * own; neither is derived from the other or from the source type.
 */
export async function seedLedgerReconcilerClient(): Promise<SeededClient> {
  const seed = CLIENTS.find((c) => c.client_id === "ledger-reconciler");
  if (!seed) {
    throw new ConfigError("clients.json", "client 'ledger-reconciler' not found");
  }
  return buildSeededClient(seed);
}

/** Dev-only service token for control-plane edges (channel matrix). */
export const DEV_SERVICE_TOKEN = TOPOLOGY.devServiceToken;

export interface CatalogServiceSeed {
  id: string;
  display_name: string;
  type: "mcp" | "http" | "a2a";
  endpoint: string;
  categories?: string[];
  tags?: string[];
  server_card_uri?: string;
  resource: string;
  connection: { profile: "oauth"; type: "authorization_code" | "token_exchange" | "id_jag" };
  approvable: boolean;
  /**
   * @spec capability-binding#capability-source-binding — whether this
   * deployment TRUSTS this service's catalog as a capability source. A
   * capability is resolved only through a trusted catalog, never through a
   * client-controlled `source_uri`; an untrusted service carries no bindings.
   */
  trusted: boolean;
  /**
   * @spec capability-binding#capability-extraction — config-relative path to
   * the retrieved tool-catalog representation for this service, present only
   * for a trusted one. Read as EXACT OCTETS ({@link TRUSTED_TOOL_CATALOGS}):
   * `catalog_digest` is over the retrieved bytes, never a parse and
   * reserialize round trip.
   */
  tool_catalog?: string;
  /** @see CatalogActionSeed — the service's declared actions (source of {@link ACTION_AMOUNT_BEARING}). */
  actions?: CatalogActionSeed[];
}

function loadCatalog(): CatalogServiceSeed[] {
  const file = "catalog.json";
  // Validate in place, then cast the parsed object so JSON key order is preserved.
  return asArray(file, readJson(file), "catalog").map((raw, i) => {
    const ctx = `catalog[${i}]`;
    const s = asObject(file, raw, ctx);
    const conn = asObject(file, s.connection, `${ctx}.connection`);
    reqString(file, s, "id", ctx);
    reqString(file, s, "display_name", ctx);
    reqEnum(file, s, "type", ctx, ["mcp", "http", "a2a"] as const);
    reqString(file, s, "endpoint", ctx);
    reqString(file, s, "resource", ctx);
    reqEnum(file, conn, "profile", `${ctx}.connection`, ["oauth"] as const);
    reqEnum(file, conn, "type", `${ctx}.connection`, [
      "authorization_code",
      "token_exchange",
      "id_jag",
    ] as const);
    if (typeof s.approvable !== "boolean") {
      throw new ConfigError(file, `${ctx}.approvable must be a boolean`);
    }
    reqBoolean(file, s, "trusted", ctx);
    if (s.categories !== undefined) reqStringArray(file, s, "categories", ctx);
    if (s.tags !== undefined) reqStringArray(file, s, "tags", ctx);
    if (s.server_card_uri !== undefined) reqString(file, s, "server_card_uri", ctx);
    if (s.tool_catalog !== undefined) {
      reqString(file, s, "tool_catalog", ctx);
      if (s.trusted !== true) {
        throw new ConfigError(file, `${ctx}.tool_catalog requires ${ctx}.trusted true`);
      }
      if (s.server_card_uri === undefined) {
        throw new ConfigError(file, `${ctx}.tool_catalog requires ${ctx}.server_card_uri`);
      }
    }
    // Same parser {@link ACTION_AMOUNT_BEARING} is built from: one validator
    // for the `actions` member, so the seed and the action schema agree.
    parseCatalogActions(file, s, ctx);
    return s as unknown as CatalogServiceSeed;
  });
}

/**
 * @spec svc-connectivity-disco: seeded catalog services (D8). The payments
 * entry's endpoint/resource/server_card_uri resolve to the (possibly
 * env-overridden) CANONICAL_RESOURCE so they track MCP_PAYMENTS_RESOURCE.
 */
export const CATALOG_SERVICES: CatalogServiceSeed[] = loadCatalog().map((svc) => {
  if (svc.resource !== DEFAULT_PAYMENTS_RESOURCE) return svc;
  const resolved: CatalogServiceSeed = {
    ...svc,
    endpoint: CANONICAL_RESOURCE,
    resource: CANONICAL_RESOURCE,
  };
  if (typeof resolved.server_card_uri === "string") {
    resolved.server_card_uri = `${CANONICAL_RESOURCE.replace(/\/mcp$/, "")}/.well-known/mcp`;
  }
  return resolved;
});

/**
 * @spec capability-binding#capability-source-binding — one deployment-trusted
 * capability source: the discovery URI a binding records as `source_uri`, and
 * the EXACT octets retrieved from it.
 *
 * The octets are carried verbatim, never re-serialized: `catalog_digest` is a
 * raw-octet digest, and the per-capability `source_digest` is extracted from
 * these same bytes, so a parse and reserialize round trip anywhere in this
 * path would commit to a representation the deployment never served.
 */
export interface TrustedToolCatalog {
  /** The `catalog.json` service this catalog belongs to. */
  service_id: string;
  /** The resource the service's actions name (an entry's `resource`). */
  resource: string;
  /** The discovery source, recorded as a binding's `source_uri`. */
  source_uri: string;
  /** The exact retrieved octets, as a UTF-8 string. */
  text: string;
  /** The tool names this catalog serves, for a configuration-time check. */
  tool_names: string[];
}

/**
 * @spec capability-binding#capability-extraction — the static tool-catalog
 * fixtures standing in for a live retrieval, loaded through the same typed,
 * validated loader as every other config file (D-config). Only a service
 * marked `trusted` with a `tool_catalog` path contributes one, so an
 * untrusted catalog is not resolvable by construction.
 *
 * The validating-server adapter resolves these snapshots at approval, and the
 * payments executor serves these same octets. This is a configured local
 * snapshot source, not a network retrieval or client-controlled URI fetch.
 */
export const TRUSTED_TOOL_CATALOGS: TrustedToolCatalog[] = loadToolCatalogs();

function loadToolCatalogs(): TrustedToolCatalog[] {
  const out: TrustedToolCatalog[] = [];
  for (const svc of CATALOG_SERVICES) {
    if (!svc.trusted || svc.tool_catalog === undefined) continue;
    const file = svc.tool_catalog;
    const text = readText(file);
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      throw new ConfigError(file, `invalid JSON: ${(e as Error).message}`);
    }
    const doc = asObject(file, parsed, "catalog");
    const tools = asArray(file, doc.tools, "catalog.tools");
    const names = tools.map((raw, i) => {
      const ctx = `catalog.tools[${i}]`;
      const tool = asObject(file, raw, ctx);
      reqString(file, tool, "name", ctx);
      reqString(file, tool, "description", ctx);
      asObject(file, tool.inputSchema, `${ctx}.inputSchema`);
      return tool.name as string;
    });
    const duplicate = names.find((n, i) => names.indexOf(n) !== i);
    if (duplicate !== undefined) {
      throw new ConfigError(file, `duplicate tool name '${duplicate}'`);
    }
    out.push({
      service_id: svc.id,
      resource: svc.resource,
      source_uri: svc.server_card_uri as string,
      text,
      tool_names: names,
    });
  }
  return out;
}

/** The JWS algorithm a request-provenance signer key may use: ES256 alone. */
export const REQUEST_PROVENANCE_ALGS = ["ES256"] as const;

/**
 * @spec request-provenance#verification (#939): the caps on the declared
 * bounds, in seconds. Each declared bound is a positive integer no larger
 * than its cap.
 */
export const REQUEST_PROVENANCE_BOUND_CAPS = {
  clock_skew_seconds: 300,
  max_assertion_lifetime_seconds: 3600,
  max_capture_age_seconds: 3600,
} as const;

/** One verification key of an authorized signer. */
export interface RequestProvenanceKeyConfig {
  kid: string;
  /** The public key's curve and coordinates only; `use` and `key_ops` are not kept. */
  public_jwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  /** The evidence types this configuration maps the key to. */
  evidence_types: string[];
  algs: (typeof REQUEST_PROVENANCE_ALGS)[number][];
}

/**
 * An originator a signer may attest for. With `sub`, the signer is a
 * user-device signer, and this entry, its only one, is the AS's own binding
 * of the signer's keys to that originator. That shape is this reference's
 * representation, not a protocol rule: it cannot express a service signer
 * narrowed to several specific principals, which the draft permits.
 */
export interface RequestProvenanceOriginatorConfig {
  iss: string;
  sub?: string;
}

/** One authorized signer (@spec request-provenance#trust-configuration). */
export interface RequestProvenanceSignerConfig {
  /** The signer identifier, which the assertion's `iss` carries. */
  iss: string;
  keys: RequestProvenanceKeyConfig[];
  originators: RequestProvenanceOriginatorConfig[];
  channel_types: string[];
}

/**
 * @spec request-provenance#trust-configuration, request-provenance#verification
 * (#939): the AS's trust configuration for the `mission-request-provenance`
 * evidence type, and its declared bounds.
 */
export interface RequestProvenanceConfig {
  /** Whether the AS accepts the type. The shipped reference does not. */
  enabled: boolean;
  clock_skew_seconds: number;
  max_assertion_lifetime_seconds: number;
  max_capture_age_seconds: number;
  signers: RequestProvenanceSignerConfig[];
}

const RP_ROOT_MEMBERS = new Set([
  "enabled",
  "clock_skew_seconds",
  "max_assertion_lifetime_seconds",
  "max_capture_age_seconds",
  "signers",
]);
const RP_SIGNER_MEMBERS = new Set(["iss", "keys", "originators", "channel_types"]);
const RP_KEY_MEMBERS = new Set(["kid", "public_jwk", "evidence_types", "algs"]);
const RP_ORIGINATOR_MEMBERS = new Set(["iss", "sub"]);
/** Public JWK members a configured key may carry; `use` and `key_ops` are validated, then dropped. */
const RP_JWK_MEMBERS = new Set(["kty", "crv", "x", "y", "alg", "kid", "use", "key_ops"]);
/** JWK members that carry private or symmetric key material (RFC 7518 Section 6). */
const RP_PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
/** The key operations of a signature key (RFC 7517 Section 4.3): the only combination it may name. */
const RP_SIGNATURE_KEY_OPS = new Set(["sign", "verify"]);

/**
 * Parse a request-provenance trust configuration from its JSON value. Refuses
 * an unknown member at any level; a duplicate signer `iss`, or a `kid`
 * repeated within one signer; a JWK with private members, a `kty` or `crv`
 * that does not fit ES256, or coordinates that are not a P-256 point; any alg
 * other than ES256; a JWK `use` other than `sig`, or `key_ops` that is not an
 * array of distinct strings naming `verify` and only `sign` and `verify`; an
 * empty key, originator, channel-type or evidence-type list; an originator
 * carrying `sub` beside another originator; and a bound that is not a
 * positive integer or exceeds its cap ({@link REQUEST_PROVENANCE_BOUND_CAPS}).
 */
export function parseRequestProvenanceConfig(
  raw: unknown,
  file = "request-provenance.json",
): RequestProvenanceConfig {
  const root = asObject(file, raw, "request-provenance");
  onlyMembers(file, root, RP_ROOT_MEMBERS, "request-provenance");
  const enabled = reqBoolean(file, root, "enabled", "request-provenance");
  const bound = (key: keyof typeof REQUEST_PROVENANCE_BOUND_CAPS): number => {
    const v = root[key];
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v <= 0) {
      throw new ConfigError(file, `${key} must be a positive integer number of seconds`);
    }
    if (v > REQUEST_PROVENANCE_BOUND_CAPS[key]) {
      throw new ConfigError(
        file,
        `${key} exceeds its cap of ${REQUEST_PROVENANCE_BOUND_CAPS[key]}`,
      );
    }
    return v;
  };
  const nonEmptyStrings = (o: Record<string, unknown>, key: string, ctx: string): string[] => {
    const v = reqStringArray(file, o, key, ctx);
    if (v.length === 0) throw new ConfigError(file, `${ctx}.${key} must be non-empty`);
    if (v.some((s) => s.length === 0)) {
      throw new ConfigError(file, `${ctx}.${key} must hold non-empty strings`);
    }
    return [...v];
  };
  const coordinate = (jwk: Record<string, unknown>, member: "x" | "y", ctx: string): string => {
    const v = jwk[member];
    if (
      typeof v !== "string" ||
      !/^[A-Za-z0-9_-]+$/.test(v) ||
      Buffer.from(v, "base64url").length !== 32 ||
      Buffer.from(v, "base64url").toString("base64url") !== v
    ) {
      throw new ConfigError(file, `${ctx}.${member} must be the base64url of a 32-byte coordinate`);
    }
    return v;
  };
  const publicJwk = (
    value: unknown,
    kid: string,
    ctx: string,
  ): RequestProvenanceKeyConfig["public_jwk"] => {
    const jwk = asObject(file, value, ctx);
    for (const member of RP_PRIVATE_JWK_MEMBERS) {
      if (Object.hasOwn(jwk, member)) {
        throw new ConfigError(file, `${ctx} carries the private member ${member}`);
      }
    }
    onlyMembers(file, jwk, RP_JWK_MEMBERS, ctx);
    if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
      throw new ConfigError(file, `${ctx} must be an EC P-256 key, the key ES256 takes`);
    }
    if (Object.hasOwn(jwk, "alg") && jwk.alg !== "ES256") {
      throw new ConfigError(file, `${ctx}.alg must be ES256`);
    }
    if (Object.hasOwn(jwk, "kid") && jwk.kid !== kid) {
      throw new ConfigError(file, `${ctx}.kid must equal the key's kid`);
    }
    // RFC 7517 Sections 4.2 and 4.3: a supplied use or key_ops must agree with
    // the one use this key has, verifying signatures, and so with each other.
    // Validated, they are dropped: neither establishes the evidence-type mapping.
    if (Object.hasOwn(jwk, "use") && jwk.use !== "sig") {
      throw new ConfigError(
        file,
        `${ctx}.use must be sig, the use of a key that verifies signatures`,
      );
    }
    if (Object.hasOwn(jwk, "key_ops")) {
      const ops = jwk.key_ops;
      if (!Array.isArray(ops) || ops.some((op) => typeof op !== "string")) {
        throw new ConfigError(file, `${ctx}.key_ops must be an array of strings`);
      }
      if (new Set(ops).size !== ops.length) {
        throw new ConfigError(file, `${ctx}.key_ops names an operation twice`);
      }
      if (!ops.includes("verify") || ops.some((op) => !RP_SIGNATURE_KEY_OPS.has(op))) {
        throw new ConfigError(
          file,
          `${ctx}.key_ops must name verify and only signature operations (sign, verify)`,
        );
      }
    }
    const key = {
      kty: "EC" as const,
      crv: "P-256" as const,
      x: coordinate(jwk, "x", ctx),
      y: coordinate(jwk, "y", ctx),
    };
    try {
      createPublicKey({ key, format: "jwk" });
    } catch {
      throw new ConfigError(file, `${ctx} is not a P-256 public key`);
    }
    return key;
  };

  const issuers = new Set<string>();
  const signers = asArray(file, root.signers, "signers").map((rawSigner, i) => {
    const ctx = `signers[${i}]`;
    const s = asObject(file, rawSigner, ctx);
    onlyMembers(file, s, RP_SIGNER_MEMBERS, ctx);
    const iss = reqString(file, s, "iss", ctx);
    if (issuers.has(iss)) throw new ConfigError(file, `${ctx}.iss ${iss} names a signer twice`);
    issuers.add(iss);
    const kids = new Set<string>();
    const keys = asArray(file, s.keys, `${ctx}.keys`).map(
      (rawKey, j): RequestProvenanceKeyConfig => {
        const kctx = `${ctx}.keys[${j}]`;
        const k = asObject(file, rawKey, kctx);
        onlyMembers(file, k, RP_KEY_MEMBERS, kctx);
        const kid = reqString(file, k, "kid", kctx);
        if (kids.has(kid)) {
          throw new ConfigError(file, `${kctx}.kid ${kid} names a key of this signer twice`);
        }
        kids.add(kid);
        const algs = nonEmptyStrings(k, "algs", kctx);
        for (const alg of algs) {
          if (!(REQUEST_PROVENANCE_ALGS as readonly string[]).includes(alg)) {
            throw new ConfigError(file, `${kctx}.algs permits ${alg}; only ES256 is supported`);
          }
        }
        return {
          kid,
          public_jwk: publicJwk(k.public_jwk, kid, `${kctx}.public_jwk`),
          evidence_types: nonEmptyStrings(k, "evidence_types", kctx),
          algs: algs as RequestProvenanceKeyConfig["algs"],
        };
      },
    );
    if (keys.length === 0) throw new ConfigError(file, `${ctx}.keys must be non-empty`);
    const originators = asArray(file, s.originators, `${ctx}.originators`).map(
      (rawOriginator, j): RequestProvenanceOriginatorConfig => {
        const octx = `${ctx}.originators[${j}]`;
        const o = asObject(file, rawOriginator, octx);
        onlyMembers(file, o, RP_ORIGINATOR_MEMBERS, octx);
        const originatorIss = reqString(file, o, "iss", octx);
        return Object.hasOwn(o, "sub")
          ? { iss: originatorIss, sub: reqString(file, o, "sub", octx) }
          : { iss: originatorIss };
      },
    );
    if (originators.length === 0) {
      throw new ConfigError(file, `${ctx}.originators must be non-empty`);
    }
    if (originators.length > 1 && originators.some((o) => o.sub !== undefined)) {
      throw new ConfigError(
        file,
        `${ctx}.originators: an originator with sub binds a user-device signer to that one originator`,
      );
    }
    return { iss, keys, originators, channel_types: nonEmptyStrings(s, "channel_types", ctx) };
  });

  return {
    enabled,
    clock_skew_seconds: bound("clock_skew_seconds"),
    max_assertion_lifetime_seconds: bound("max_assertion_lifetime_seconds"),
    max_capture_age_seconds: bound("max_capture_age_seconds"),
    signers,
  };
}

/**
 * Load + validate config/request-provenance.json: parsed strictly (a
 * duplicated member refuses), then {@link parseRequestProvenanceConfig}.
 */
export function loadRequestProvenanceConfig(
  text: string = readText("request-provenance.json"),
): RequestProvenanceConfig {
  const file = "request-provenance.json";
  let raw: unknown;
  try {
    raw = parseStrictJson(text);
  } catch (e) {
    if (e instanceof DuplicateMemberError) {
      throw new ConfigError(file, `ambiguous configuration: ${e.message}`);
    }
    throw new ConfigError(file, `invalid JSON: ${(e as Error).message}`);
  }
  return parseRequestProvenanceConfig(raw, file);
}

/**
 * The validated shipped request-provenance configuration (@see
 * loadRequestProvenanceConfig). Validated at load like every file here. The
 * shipped file does not enable the type; the as-native target's opt-in
 * request intake (`requestIntake`, #939 slice 2b-2, D1221) reads only its
 * declared bounds, for the intake and the AS alike.
 */
export const REQUEST_PROVENANCE_CONFIG: RequestProvenanceConfig = loadRequestProvenanceConfig();
