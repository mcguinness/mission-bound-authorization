import { createHash, timingSafeEqual } from "node:crypto";
import type Provider from "oidc-provider";
import { LifecycleConflictError, type MissionKernel, StaleVersionError } from "../kernel/kernel.js";
import { UNKNOWN_TERMINATION_REASON } from "../kernel/termination.js";
import type { MissionRecord } from "../kernel/types.js";
import type { KoaCtx } from "./provider.js";

/** Explicit client-wide grants for this issuer's opaque client credentials
 * tokens. Operator authentication and its policy are independent of issuance. */
export interface RecordPolicy {
  clients: readonly {
    id: string;
    scopes: readonly ("mission:read" | "mission:end")[];
    approvedAuthority?: boolean;
    /** @spec commitments#disclosure (#2095): the deployment authorizes the
     * client to read its own Missions' `approval_event_id` on the JSON read. */
    approvalEvent?: boolean;
    audiences?: readonly string[];
    /**
     * @spec mission-base#lifecycle, mission-base#management (#2095, D1411,
     * D1413): the deployment's explicit policy that this client alone holds
     * its credentials and may end the Missions of every resource owner it
     * serves. Configuration, never metadata. A Mission of the client receives
     * the `none` renewal form only where this holds, beside `mission:end`,
     * when it is created, and records a client-wide ending authorization
     * then. A client-wide `DELETE` needs it at the request, whatever the
     * Mission's renewal form: `mission:end` alone ends no Mission, and a
     * later withdrawal stops the client ending any, though it changes no
     * recorded form or ending authorization.
     */
    exclusiveControl?: boolean;
  }[];
  operators: readonly { id: string; secret: string; owners: readonly string[] }[];
}

/** The token endpoint authentication methods of a registered confidential client. */
export const CONFIDENTIAL_AUTH_METHODS = ["private_key_jwt", "client_secret_basic"] as const;

export function validateRecordPolicy(policy: RecordPolicy, clients: Record<string, unknown>[]): void {
  if (!policy.operators.length) throw new Error("record access requires a bodyless DELETE operator");
  const ids = new Set<string>();
  for (const grant of policy.clients) {
    const client = clients.find((c) => c.client_id === grant.id);
    if (!grant.id || !grant.scopes.length || ids.has(grant.id) || !client || !(CONFIDENTIAL_AUTH_METHODS as readonly string[]).includes(String(client.token_endpoint_auth_method))) {
      throw new Error("record access requires a unique registered confidential client");
    }
    // @spec mission-base#management (#2095, D1411): the endpoint token comes
    // by the client credentials grant, which the client's own registration
    // permits; the server never adds a grant type to a registration.
    if (!Array.isArray(client.grant_types) || !client.grant_types.includes("client_credentials")) {
      throw new Error(`record access for client ${grant.id} requires its registration to list the client_credentials grant type`);
    }
    ids.add(grant.id);
  }
  for (const op of policy.operators) {
    if (!op.id || !op.owners.length || ids.has(op.id) || clients.some((c) => c.client_id === op.id) || op.secret.length < 32) {
      throw new Error("record operators require distinct client identifiers and a strong secret");
    }
    ids.add(op.id);
  }
}

function operator(value: string, policy: RecordPolicy) {
  const encoded = /^Basic ([A-Za-z0-9+/]+=*)$/i.exec(value)?.[1];
  if (!encoded) return;
  const credentials = Buffer.from(encoded, "base64").toString();
  const split = credentials.indexOf(":");
  if (split <= 0) return;
  const decode = (s: string) => decodeURIComponent(s.replace(/\+/g, " "));
  const hash = (s: string) => createHash("sha256").update(s).digest();
  try {
    const id = decode(credentials.slice(0, split));
    const secret = decode(credentials.slice(split + 1));
    return policy.operators.find((op) => op.id === id && timingSafeEqual(hash(secret), hash(op.secret)));
  } catch {
    return;
  }
}

/** The media ranges a request accepts, without parameters; a range with
 * `q=0` is not acceptable (RFC 9110, Sections 12.4.2 and 12.5.1). */
function acceptedRanges(header: string): string[] {
  return header.split(",").flatMap((part) => {
    const [range = "", ...params] = part.split(";").map((s) => s.trim().toLowerCase());
    const q = params.find((p) => /^q\s*=/.test(p));
    const weight = q === undefined ? 1 : Number(q.slice(q.indexOf("=") + 1));
    return range && weight > 0 ? [range] : [];
  });
}

/**
 * @spec mission-base#record, mission-base#disclosure, commitments#disclosure
 * (#2095, D1417 call 2): the Mission Record's JSON form for one reader, the
 * one place a read projects the record. The base's members, then each
 * extension's member only where the configuration implements that extension
 * and the reader is authorized for it: `approval_event_id` only where
 * Commitments is implemented. The record keeps its internal approval
 * transaction identifier, and its internal proposal state, whatever this
 * projects; no proposal member (`proposed_authority`, `proposal_hash`) is
 * projected here.
 */
export function recordReadBody(
  record: MissionRecord,
  issuer: string,
  reader: { approvedAuthority?: boolean | undefined; approvalEvent?: boolean | undefined } | undefined,
  implemented: { commitments: boolean },
): Record<string, unknown> {
  return {
    id: record.id, issuer, state: record.state, expires_at: record.expires_at,
    ...(record.termination ? { termination: record.termination } : {}),
    ...(reader?.approvedAuthority ? { authority_set: record.authority_set } : {}),
    ...(implemented.commitments && reader?.approvalEvent ? { approval_event_id: record.approval_event_id } : {}),
  };
}

/**
 * @spec status#conditional-revocation (W2, D1422 3b): the strong entity tag
 * (RFC 9110, Sections 8.8.1 and 8.8.3) of one JSON record representation: a
 * SHA-256 over the committed state version, a NUL, and the exact body bytes.
 * Views differ in their bytes, an observed but uncommitted termination
 * changes them, and a suspension and resumption advance the version, so each
 * yields its own tag.
 */
export function recordEntityTag(version: number, body: string): string {
  return `"${createHash("sha256").update(`${version}\0${body}`, "utf8").digest("base64url")}"`;
}

/** One `If-Match` list element: optional whitespace, an optional entity tag, then a comma or the end. */
const IF_MATCH_ELEMENT = /[ \t]*(?:(W\/)?("[\x21\x23-\x7e\x80-\xff]*")[ \t]*)?(,|$)/y;

/**
 * RFC 9110, Section 13.1.1: `*`, or the strong entity tags the field lists
 * (a weak tag never matches under strong comparison). Undefined when the
 * field does not parse, which makes the condition false (step 3).
 */
function ifMatchTags(field: string): "*" | string[] | undefined {
  if (/^[ \t]*\*[ \t]*$/.test(field)) return "*";
  const strong: string[] = [];
  let at = 0;
  while (at < field.length) {
    IF_MATCH_ELEMENT.lastIndex = at;
    const element = IF_MATCH_ELEMENT.exec(field);
    if (!element) return undefined;
    if (element[2] !== undefined && element[1] === undefined) strong.push(element[2]);
    if (element[3] === "") break;
    at = IF_MATCH_ELEMENT.lastIndex;
  }
  return strong;
}

/**
 * @spec mission-base#management, mission-base#lifecycle,
 * status#lifecycle-authorization (#2095, D1411, D1413, D1460): whether the
 * record policy authorizes `client` to end Mission `id` by a client-wide
 * `DELETE`, in ONE place: the record `DELETE` of a client's endpoint token
 * and a `suspend` that schedules a `revoke` both call it, so scheduling a
 * revocation never needs less than performing it does. The policy's
 * `mission:end` for the client, the Mission's own client, the client's
 * exclusive control now, and, for a Mission that does not renew by refresh
 * tokens, a recorded ending authorization that names the client client-wide.
 * The Mission's client is read before its renewal, so a failure reading the
 * renewal reaches only that client. An operator authenticates at the record
 * endpoint alone and is never a registered client, so its `DELETE`
 * authorization is not this one.
 */
export function recordEndAuthorized(policy: RecordPolicy, kernel: MissionKernel, client: string, id: string): boolean {
  const grant = policy.clients.find((c) => c.id === client && c.scopes.includes("mission:end"));
  if (!grant || kernel.clientIdOf(id) !== client || grant.exclusiveControl !== true) return false;
  const renewal = kernel.renewalOf(id);
  return !renewal || renewal.form === "refresh" || (renewal.ending.client_id === client && renewal.ending.breadth === "client-wide");
}

/**
 * @spec mission-base#management, status#mission-status-authentication (W2,
 * D1441 A, D1460 R-F1): the deployment's Mission Status read policy for a
 * signed read. Undefined where it authorizes no signed read of that Mission
 * for that client. Otherwise the disclosures it authorizes: `projectAudience`
 * for a requested audience's projection, then `joinDisclosure` and
 * `discloseProvenance`. The Mission's own client (`owner`) reads the Mission's
 * signed state by its record grant alone; ownership authorizes none of these
 * disclosures. Supplied by the provider from the rules every Mission Status
 * Response it builds applies, so they cannot disagree.
 */
export type StatusReadPolicy = (
  client: string, missionId: string, audience: string | undefined, owner: boolean,
) => { projectAudience?: true; joinDisclosure?: true; discloseProvenance?: true } | undefined;

// @spec mission-base#management, status#mission-status
export async function serveRecord(
  ctx: KoaCtx, id: string, policy: RecordPolicy, provider: Provider, kernel: MissionKernel,
  issuer: string, signedType: string | undefined, rateLimited: (client: string, nonce: string) => boolean,
  implemented: { commitments: boolean } = { commitments: true },
  statusRead: StatusReadPolicy = (_client, _id, _audience, owner) => (owner ? {} : undefined),
): Promise<void> {
  ctx.set("Cache-Control", "no-store");
  ctx.set("Vary", "Accept");
  const read = ctx.method === "GET";
  const accept = ctx.get("accept");
  const ranges = acceptedRanges(accept);
  // @spec status#mission-status-request: a signed read names the signed type
  // alone; with no preference, or one that admits JSON, the read is the base JSON.
  const signed = read && signedType !== undefined && ranges.length === 1 && ranges[0] === signedType;
  const json = !accept.trim() || ranges.some((r) => r === "application/json" || r === "application/*" || r === "*/*");
  const nonce = ctx.req.headers["mission-nonce"];
  const audience = ctx.req.headers["mission-audience"];
  const validNonce = typeof nonce === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(nonce);
  const fail = (status: number, error: string, challenge?: string) => {
    if (challenge) ctx.set("WWW-Authenticate", `${challenge}, resource_metadata="${issuer}/.well-known/oauth-protected-resource/missions"`);
    ctx.status = status;
    ctx.body = {
      error,
      ...(signed || status === 406 ? { error_description: "The Mission Status request could not be served." } : {}),
      ...(read && validNonce ? { nonce } : {}),
    };
  };
  // @spec status#mission-status-processing (W2, D1443): one order for every
  // request here, the Status read's: the credential (step 1), then the
  // request syntax (step 2), then authorization (step 3), then the read. Only
  // a credential that cannot be read as one, a repeated or combined
  // `Authorization` field (mission-base#management's mixed credentials),
  // is refused before it.
  if ((ctx.req.headersDistinct.authorization?.length ?? 0) > 1 || ctx.get("authorization").includes(",")) {
    return fail(400, "invalid_request");
  }
  const malformed = () =>
    ["mission-nonce", "mission-audience", "accept"].some((name) => (ctx.req.headersDistinct[name]?.length ?? 0) > 1) ||
    ctx.req.headers["transfer-encoding"] !== undefined || Number(ctx.req.headers["content-length"] ?? 0) !== 0 ||
    Object.keys(ctx.query).length > 0 ||
    (signed ? (!validNonce || (audience !== undefined &&
      (typeof audience !== "string" || !/^[!-+\--~]{1,2048}$/.test(audience)))) :
      nonce !== undefined || audience !== undefined);

  const auth = ctx.get("authorization");
  let grant: RecordPolicy["clients"][number] | undefined;
  let op: RecordPolicy["operators"][number] | undefined;
  // @spec mission-base#lifecycle, mission-base#management (#2095, D1409,
  // D1411, D1413): how the policy composes with a Mission's recorded ending
  // authorization. The breadth is recorded at creation: this server records
  // an ending authorization only where the policy stated the client's
  // exclusive control then, so it is client-wide; a DELETE of a Mission that
  // does not renew by refresh tokens reads it (below). The authorization to
  // exercise it is read at each request: an endpoint token by the client
  // credentials grant, the policy's `mission:end` for the token's client,
  // and, for a DELETE, the policy's exclusive control for that client now.
  // Withdrawing any of them restores nothing, even under an endpoint token
  // issued before.
  if (!auth) return fail(401, "unauthorized", 'Bearer realm="missions"');
  let client: string | undefined;
  if (/^Basic /i.test(auth)) {
    if (read) return fail(401, "unauthorized", 'Bearer realm="missions"');
    op = operator(auth, policy);
    if (!op) return fail(401, "invalid_client", 'Basic realm="missions"');
  } else {
    const bearer = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i.exec(auth)?.[1];
    const token = bearer ? await provider.ClientCredentials.find(bearer) : undefined;
    // @spec mission-base#management, status#mission-status-authentication
    // (D1463): an invalid token, or one for another resource, gets the base's
    // 401 `invalid_token` on every representation, the signed read's
    // included; the Status error body's `unauthorized` is the Lifecycle POST's.
    if (!token?.isValid || token.aud !== `${issuer}/missions` || token.jkt || token["x5t#S256"]) {
      return fail(401, "invalid_token", 'Bearer error="invalid_token"');
    }
    const scope = read ? "mission:read" : "mission:end";
    if (!token.scopes.has(scope)) return fail(403, "insufficient_scope", `Bearer error="insufficient_scope", scope="${scope}"`);
    client = token.clientId;
    grant = policy.clients.find((c) => c.id === token.clientId && c.scopes.includes(scope));
  }
  if (read && !signed && !json) return fail(406, "not_acceptable");
  if (malformed()) return fail(400, "invalid_request");
  // @spec status#security-considerations: the per-consumer limit falls
  // between request syntax and authorization, so no Mission has been read.
  if (signed && validNonce && client && rateLimited(client, nonce)) return;
  if (!op && (!grant || (typeof audience === "string" && !grant.audiences?.includes(audience)))) return fail(404, "not_found");
  try {
    // @spec status#mission-status-anti-oracle, mission-base#management (D1458
    // review): authorization is decided on the Mission's client alone, before
    // the record, its lineage or an ancestor is read, so a failure reading
    // them reaches only a caller authorized for the Mission; any other gets
    // the 404 an unknown identifier gets.
    const clientId = kernel.clientIdOf(id);
    if (clientId === undefined) return fail(404, "not_found");
    const owner = op ? op.owners.includes(clientId) : grant?.id === clientId;
    // @spec mission-base#management, status#mission-status-authentication
    // (W2, D1441 A): another client's Mission is read only as the signed
    // representation, only under the deployment's Status read policy for
    // that client and that Mission, and never ended. The JSON record, a
    // DELETE, and a read the policy does not authorize each get the 404 an
    // unknown identifier gets. The audience was authorized above.
    // A read policy that cannot be evaluated authorizes nothing.
    let disclosure: ReturnType<typeof statusRead>;
    try {
      disclosure = read && signed && grant ? statusRead(grant.id, id, typeof audience === "string" ? audience : undefined, owner) : undefined;
    } catch {
      disclosure = undefined;
    }
    if (!owner && !disclosure) return fail(404, "not_found");
    // @spec status#mission-status-authentication (D1460 R-F1): each requested
    // projection is authorized independently, for the Mission's own client
    // too; an unauthorized one gets the 404 an unknown identifier gets.
    if (signed && typeof audience === "string" && disclosure?.projectAudience !== true) return fail(404, "not_found");
    // @spec mission-base#management, mission-base#lifecycle (#2095, D1411,
    // D1413): a client token is issued for no resource owner, so its DELETE
    // is client-wide. It needs, beside the policy's `mission:end` read above,
    // the policy under which an ending authorization holds client-wide: the
    // client's exclusive control, whatever the Mission's renewal form,
    // `refresh` included. Without it the uniform 404, as for an unknown
    // identifier. An operator's DELETE is authorized independently, and a
    // read needs no exclusive control. A Mission that does not renew by
    // refresh tokens is ended by a client token only where its recorded
    // ending authorization names the token's client with a breadth that
    // covers a token issued for no resource owner: client-wide, as recorded
    // at creation ({@link recordEndAuthorized}).
    if (!read && grant && !recordEndAuthorized(policy, kernel, grant.id, id)) return fail(404, "not_found");
    // The caller is authorized for this Mission: the record, its lineage and
    // any ancestor are read now, and a failure is 503.
    const preconditionFailed = () => {
      ctx.body = null;
      ctx.status = 412;
    };
    // D1482: the read of the record, the condition and the ending a DELETE
    // observes are one decision, so the ending it observes is the ending it
    // commits. A revocation it commits is a decision of its own (below).
    const seen = kernel.decide(() => {
      const record = kernel.observedRecord(id);
      if (!record) return fail(404, "not_found");
      if (record.issuer !== issuer || !["active", "suspended", "terminated"].includes(record.state)) return fail(503, "unavailable");
      // @spec status#conditional-revocation (W2, D1422 3b, D1426): the selected
      // representation is the JSON body the record policy's read authorization
      // gives the authenticated party for this Mission: the policy's
      // `mission:read` grant for the token's client, which owns the Mission,
      // whatever scopes the request's own token carries. An operator, or a
      // client without that grant, has none, so no listed tag matches it. A
      // signed read carries no tag.
      // @spec mission-base#record, mission-base#gating (D1488 item 2): the JSON
      // representation reports no lifecycle that cannot be read, the
      // Mission's own or an ancestor's: the read answers 503 after its
      // authorization, as the signed one does, until the state reads again.
      // A DELETE is decided by the kernel: under an unreadable ancestor it
      // revokes; for the Mission's own unreadable lifecycle it answers 503.
      if (read && !signed && record.termination?.reason === UNKNOWN_TERMINATION_REASON) return fail(503, "unavailable");
      const reader = grant && policy.clients.find((c) => c.id === grant?.id && c.scopes.includes("mission:read"));
      const body = reader && !signed ? JSON.stringify(recordReadBody(record, issuer, reader, implemented)) : undefined;
      const tag = body !== undefined ? recordEntityTag(record.version, body) : undefined;
      // RFC 9110, Sections 13.1.1 and 13.2.1: evaluated after every check above,
      // so a request that fails one gets that response. A false condition is
      // 412 with no body and no tag, the Mission unchanged, even where it has
      // already ended (D1426: no "already applied" success).
      const conditional = ctx.req.headersDistinct["if-match"];
      const condition = conditional === undefined ? undefined : ifMatchTags(conditional.join(", "));
      if (conditional !== undefined && condition !== "*" && !(tag !== undefined && condition?.includes(tag))) {
        return preconditionFailed();
      }
      // D1482: an ending a DELETE only observes (a due schedule, or expiry,
      // not yet written) commits at the same instant, before it answers; a due
      // schedule that cannot be written is 503.
      const ended = !read && record.state === "terminated" ? kernel.currentRecord(id) : undefined;
      return { record, body, tag, condition, ended };
    });
    if (!seen) return;
    const { record, body, tag, condition, ended } = seen;
    if (!read) {
      // The unreadable lifecycle an unreadable ancestor gives is no ending, so
      // the revocation proceeds.
      if (ended?.state !== "terminated" || ended.termination?.reason === UNKNOWN_TERMINATION_REASON) {
        // @spec status#conditional-revocation (D1426): a listed tag matched
        // the representation at this version, so the revocation commits only
        // at that version; a commit since, the expiry clock's included, is
        // 412. `*` names no version.
        const atVersion = condition !== undefined && condition !== "*";
        try {
          // @spec mission-base#management (D1478 K5): the authenticated
          // acting party, recorded with the commit.
          kernel.transition(id, "revoke", {
            ...(atVersion ? { expectedVersion: record.version } : {}),
            actingParty: op ? { id: op.id, kind: "operator" } : { id: client as string, kind: "client" },
          });
        } catch (err) {
          if (!(err instanceof StaleVersionError || err instanceof LifecycleConflictError)) throw err;
          if (atVersion) return preconditionFailed();
          // @spec mission-base#management: an unconditional DELETE that lost
          // the race to another ending (the expiry clock crossing
          // `expires_at`) answers as for an ended Mission, once a re-read
          // shows it ended; any other failure stays 503.
          if (kernel.observedRecord(id)?.state !== "terminated") throw err;
        }
      }
      // @spec mission-base#management: the committed ending answers the
      // request, and it gates every lineage. Removing the provider's grant is
      // cleanup: a failure, such as storage that also stops token issuance,
      // leaves the grant for a later DELETE and never reports the ending as an
      // error.
      ctx.status = 204;
      if (record.grant_id) {
        try {
          await (await provider.Grant.find(record.grant_id))?.destroy();
        } catch {
          // The response already reports the committed ending.
        }
      }
      return;
    }
    if (signed && grant && validNonce) {
      ctx.body = await kernel.signedStatus(id, {
        nonce, requester: grant.id, caller: grant.id,
        ...(typeof audience === "string" ? { audience } : {}),
        ...(disclosure?.joinDisclosure ? { joinDisclosure: true } : {}),
        ...(disclosure?.discloseProvenance ? { discloseProvenance: true } : {}),
      });
      ctx.set("Content-Type", signedType);
    } else {
      // @spec commitments#disclosure, mission-base#disclosure (#2095): the
      // Mission's approval_event_id, to its own client where the deployment
      // implements Commitments and authorizes the client for that fact. The
      // signed Status carries none, and an operator reads nothing here.
      // @spec status#conditional-revocation: the body is sent as the exact
      // bytes its strong entity tag covers.
      ctx.set("Content-Type", "application/json; charset=utf-8");
      ctx.body = body;
      ctx.set("ETag", tag as string);
    }
    ctx.status = 200;
  } catch {
    fail(503, "unavailable");
  }
}
