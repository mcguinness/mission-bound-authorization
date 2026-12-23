/**
 * @spec authority-server#mission-join (#557)
 *
 * The baseline MAS Join on the COMPOSED demo stack, end to end and with
 * nothing stubbed across the seam: the real authorization server mints an
 * ordinary DPoP-bound OAuth credential (a `scope`, the join route's own
 * audience, no `mission` claim), the client presents it over the MAS-governed
 * HTTP MCP channel with the propagated `Mission-Reference` field, and the
 * resource joins it to a Mission the kernel actually approved before
 * permitting a read against that Mission's own Authority Set. The join route
 * is its own resource, which is not Mission-governed (#1531, D741); the
 * payments resource stays governed, as its metadata declares.
 *
 * This is the configured-route half of the feature: `config/mas-join.json`
 * (the loader), the channel's `masGoverned` validator, the PEP's `masJoin`
 * wiring, and the scope-to-authority evaluator all have to line up, and only
 * the composed stack proves they do. Auto-skips without a live OpenFGA, so
 * every conformance claim also anchors on the always-run unit coverage in
 * `services/mcp-payments/test/mas-join.test.ts`.
 */

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { calculateJwkThumbprint, exportJWK, generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isMissionGovernedResource, validateMissionIntent } from "@mission/authorization-server";
import { CANONICAL_RESOURCE, DERIVATION_POLICY, GOVERNED_RESOURCES, MAS_JOIN, TOPOLOGY } from "@mission/demo-data";
import { createHttpMediatedClient, type DpopKeys } from "@mission/mcp-payments";
import { composeStack, type DemoStack } from "../src/stack.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";
/** @spec runtime#idempotency (#917): each stack gets its own single-writer claim file. */
const tempClaimsFile = (): string => join(mkdtempSync(join(tmpdir(), "demo-claims-")), "claims.sqlite");
const tempReservationsFile = (): string => join(mkdtempSync(join(tmpdir(), "demo-reservations-")), "write-reservations.sqlite");

/**
 * The shared namespace's contract-stating scope value (#249 C.3b): a Mission
 * approved now carries the current payments contract (D989), so the ordinary
 * credential is issued under the value whose mapping states it.
 */
const PAYMENTS_READ = "payments.read.2026-11-02";


const API_URL = process.env.OPENFGA_HTTP_URL ?? TOPOLOGY.openfga.url;
const KEY = process.env.OPENFGA_PRESHARED_KEY ?? TOPOLOGY.openfga.presharedKey;
const CA = process.env.OPENFGA_CA_CERT;
/** A dedicated port, so this never collides with a running demo. */
const AS_PORT = 14557;

async function reachable(): Promise<boolean> {
  try {
    if (CA) process.env.NODE_EXTRA_CA_CERTS = CA;
    return (await fetch(`${API_URL}/healthz`, { headers: { authorization: `Bearer ${KEY}` } })).ok;
  } catch {
    return false;
  }
}
const up = await reachable();
const d = up ? describe : describe.skip;
if (!up) console.warn("OpenFGA unreachable; skipping the composed MAS Join stack test");

let stack: DemoStack;
let missionId: string;
let credential: string;
let dpopKeys: DpopKeys;
const cleanups: (() => Promise<void> | void)[] = [];

d("composed stack: the MAS-governed channel joins an ordinary credential (#557)", () => {
  beforeAll(async () => {
    stack = await composeStack({
      openfgaUrl: API_URL,
      presharedKey: KEY,
      ...(CA ? { caCertPath: CA } : {}),
      withAuthServer: true,
      asPort: AS_PORT,
      claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile(),
      resourcePolicyStore: { bootstrap: "development" },
    });
    if (stack.masGovernedChannel) cleanups.push(stack.masGovernedChannel.close);
    if (stack.authServer) cleanups.push(stack.authServer.closeAuthServer);

    // A Mission the kernel really approved, whose subject is issuer-qualified
    // under THIS AS: rule 3 is byte-equality on the (iss, sub) pair, and the
    // credential's authenticated issuer is the resource's own AS.
    const intent = validateMissionIntent(
      JSON.stringify({
        goal: "Read approved Acme invoices for the quarter",
        target_resources: [DERIVATION_POLICY.ceiling[0].resource],
        expires_at: FIXTURE_EXPIRES_AT,
      }),
    );
    missionId = stack.kernel.approve({
      intent,
      proposedAuthority: [
        {
          type: "mission_resource_access",
          resource: DERIVATION_POLICY.ceiling[0].resource,
          actions: ["payments:invoice.read"],
          constraints: { vendors: ["acme"] },
        },
      ],
      subject: { iss: stack.issuer, sub: "alice" },
      approver: { iss: stack.issuer, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-mas-join-stack",
    }).id;

    // The credential: minted by the AS's own dev ordinary-issuance route, so
    // it verifies on the published jwks_uri exactly as a Mission-bound token
    // does. It carries a scope and NO mission claim. The route is the
    // operator's, under the token the composition registers (D1466).
    dpopKeys = await generateKeyPair("ES256", { extractable: true });
    const jkt = await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey));
    const operatorToken = stack.authServer?.operatorServiceToken;
    if (!operatorToken) throw new Error("the stack runs the AS");
    const res = await fetch(`http://localhost:${AS_PORT}/dev/ordinary-token`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": operatorToken },
      body: JSON.stringify({ sub: "alice", client_id: "ap-agent", scope: PAYMENTS_READ, jkt }),
    });
    expect(res.status, await res.clone().text()).toBe(200);
    credential = ((await res.json()) as { access_token: string }).access_token;
  }, 60_000);

  afterAll(async () => {
    for (const close of cleanups.splice(0).reverse()) await close();
  });

  /**
   * Present the credential on the composed stack's MAS-governed channel.
   * The streamable-HTTP transport is ONE session per channel, and the stack
   * starts exactly one governed channel, so this test connects once: the
   * per-reference negatives (absent, malformed, conflicting) belong to
   * `services/mcp-payments/test/mcp-http-channel.test.ts`, which builds a
   * fresh channel per case.
   */
  async function callGoverned(reference: string) {
    const channel = stack.masGovernedChannel;
    if (!channel) throw new Error("no MAS-governed channel: config/mas-join.json does not govern this resource");
    const { client, close } = await createHttpMediatedClient(channel.url, credential, dpopKeys, {
      "mission-reference": reference,
    });
    cleanups.push(close);
    return client.callTool("get_invoice", { invoice_id: "inv-1" });
  }

  it("starts the MAS-governed channel because config/mas-join.json names this resource governed", () => {
    expect(stack.masGovernedChannel).toBeDefined();
  });

  it("carries no mission claim on the credential, so ONLY the propagated reference names the Mission", () => {
    const claims = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString()) as Record<
      string,
      unknown
    >;
    expect(claims.mission).toBeUndefined();
    expect(claims.scope).toBe(PAYMENTS_READ);
    expect(claims.aud).toBe(MAS_JOIN.join_resource);
  });

  it("serves the join route as its own resource, not Mission-governed, while the payments resource stays governed (#1531, D741)", async () => {
    const channel = stack.masGovernedChannel;
    if (!channel) throw new Error("no MAS-governed channel");
    const joinMetadata = (await (await fetch(new URL("/.well-known/oauth-protected-resource", channel.url))).json()) as Record<
      string,
      unknown
    >;
    expect(joinMetadata.resource).toBe(MAS_JOIN.join_resource);
    expect(joinMetadata).not.toHaveProperty("mission_required");
    const payments = stack.server.protectedResourceMetadata();
    expect(payments.resource).toBe(CANONICAL_RESOURCE);
    expect(payments.mission_required).toBe(true);
    // The published statement accepts the join identifier as an alias of the
    // payments boundary, from this AS only, for the at+jwt token profile.
    const statement = payments.enforcement_scope_statement as {
      enforcement_boundaries: { versions: { boundaries: { boundary: string; audience_aliases?: unknown[] }[] }[] };
    };
    for (const version of statement.enforcement_boundaries.versions) {
      const declared = version.boundaries.find((b) => b.boundary === CANONICAL_RESOURCE);
      expect(declared?.audience_aliases).toContainEqual({ issuer: stack.issuer, token_profile: "at+jwt", alias: MAS_JOIN.join_resource });
    }
    // The AS's own governed-resource policy agrees: payments is governed,
    // the join resource is not.
    expect(isMissionGovernedResource(GOVERNED_RESOURCES, CANONICAL_RESOURCE)).toBe(true);
    expect(isMissionGovernedResource(GOVERNED_RESOURCES, MAS_JOIN.join_resource)).toBe(false);
  });

  it("permits a joined read end to end, with authority drawn from the referenced Mission", async () => {
    const res = await callGoverned(`id="${missionId}", issuer="${stack.issuer}"`);
    expect(res.ok, JSON.stringify(res)).toBe(true);
  });
}, 60_000);
