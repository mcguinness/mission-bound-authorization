import { createHash, timingSafeEqual } from "node:crypto";
import type Provider from "oidc-provider";
import type { MissionKernel } from "../kernel/kernel.js";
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

/**
 * @spec mission-base#lifecycle (#2095, D1409): whether the ending authorization
 * recorded at Mission `id`'s creation covers a client-credentials endpoint
 * token of `caller`: the authorization names the caller, which is the Mission's own
 * client, and holds client-wide. A token for itself is issued for no resource
 * owner, so it never satisfies an authorization that holds only for one. Client
 * identity alone, and a Mission recorded without one, end nothing.
 */
function endingAuthorizationCovers(kernel: MissionKernel, id: string, client: string, caller: string | undefined): boolean {
  if (caller === undefined || caller !== client) return false;
  const renewal = kernel.renewalOf(id);
  return renewal !== undefined && renewal.form !== "refresh" &&
    renewal.ending.client_id === caller && renewal.ending.resource_owner === undefined;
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

// @spec mission-base#management, status#mission-status
export async function serveRecord(
  ctx: KoaCtx, id: string, policy: RecordPolicy, provider: Provider, kernel: MissionKernel,
  issuer: string, signedType: string | undefined, rateLimited: (client: string, nonce: string) => boolean,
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
  if (["authorization", "mission-nonce", "mission-audience", "accept"].some((name) =>
      (ctx.req.headersDistinct[name]?.length ?? 0) > 1) ||
      ctx.req.headers["transfer-encoding"] !== undefined || Number(ctx.req.headers["content-length"] ?? 0) !== 0 ||
      Object.keys(ctx.query).length || ctx.get("authorization").includes(",")) return fail(400, "invalid_request");
  if (read && !signed && !json) return fail(406, "not_acceptable");
  if (signed ? (!validNonce || (audience !== undefined &&
      (typeof audience !== "string" || !/^[!-+\--~]{1,2048}$/.test(audience)))) :
      nonce !== undefined || audience !== undefined) return fail(400, "invalid_request");

  const auth = ctx.get("authorization");
  let grant: RecordPolicy["clients"][number] | undefined;
  let op: RecordPolicy["operators"][number] | undefined;
  // @spec mission-base#lifecycle, mission-base#management (#2095, D1409): a
  // DELETE whose token no static grant covers is authorized only by the
  // ending authorization recorded on that Mission for this client.
  let ender: string | undefined;
  if (!auth) return fail(401, "unauthorized", 'Bearer realm="missions"');
  if (/^Basic /i.test(auth)) {
    if (read) return fail(401, "unauthorized", 'Bearer realm="missions"');
    op = operator(auth, policy);
    if (!op) return fail(401, "invalid_client", 'Basic realm="missions"');
  } else {
    const bearer = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i.exec(auth)?.[1];
    const token = bearer ? await provider.ClientCredentials.find(bearer) : undefined;
    if (!token?.isValid || token.aud !== `${issuer}/missions` || token.jkt || token["x5t#S256"]) {
      return fail(401, signed ? "unauthorized" : "invalid_token", 'Bearer error="invalid_token"');
    }
    const scope = read ? "mission:read" : "mission:end";
    if (!token.scopes.has(scope)) return fail(403, "insufficient_scope", `Bearer error="insufficient_scope", scope="${scope}"`);
    grant = policy.clients.find((c) => c.id === token.clientId && c.scopes.includes(scope));
    if (!grant && !read && token.clientId) ender = token.clientId;
    if (signed && validNonce && token.clientId && rateLimited(token.clientId, nonce)) return;
    if ((!grant && !ender) || (typeof audience === "string" && !grant?.audiences?.includes(audience))) return fail(404, "not_found");
  }
  try {
    const record = kernel.observedRecord(id);
    if (!record || !(op ? op.owners.includes(record.client_id) : grant ? grant.id === record.client_id : endingAuthorizationCovers(kernel, id, record.client_id, ender))) {
      return fail(404, "not_found");
    }
    if (record.issuer !== issuer || !["active", "suspended", "terminated"].includes(record.state)) return fail(503, "unavailable");
    if (!read) {
      if (record.state !== "terminated") kernel.transition(id, "revoke");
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
      });
      ctx.set("Content-Type", signedType);
    } else {
      ctx.body = {
        id, issuer, state: record.state, expires_at: record.expires_at,
        ...(record.termination ? { termination: record.termination } : {}),
        ...(grant?.approvedAuthority ? { authority_set: record.authority_set } : {}),
        // @spec commitments#disclosure, mission-base#disclosure (#2095): the
        // Mission's approval_event_id, to its own client where the deployment
        // authorizes it for that fact. The signed Status carries none, and an
        // operator reads nothing here.
        ...(grant?.approvalEvent ? { approval_event_id: record.approval_event_id } : {}),
      };
    }
    ctx.status = 200;
  } catch {
    fail(503, "unavailable");
  }
}
