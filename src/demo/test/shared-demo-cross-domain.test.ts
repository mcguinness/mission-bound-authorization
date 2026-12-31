/**
 * @spec cross-domain#origin-principal-mapping, cross-domain#validation-at-resource-as:
 * in the shared demo composition the Resource AS redeems a cross-domain
 * grant from a Mission this AS issued. The grant's own (iss, sub) and the
 * Mission's Subject both name this AS's issuer, so the composition's one
 * mapping entry names it too; the exhibit's cross-domain leg depends on it.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CANONICAL_RESOURCE, TOPOLOGY } from "@mission/demo-data";
import { SAAS_RESOURCE } from "@mission/mcp-saas";
import { Fga } from "@mission/pdp";
import { decodeJwt } from "jose";
import { afterAll, beforeAll, describe, expect, it, type MockInstance, vi } from "vitest";
import { issueMissionToken } from "../src/approval-console.js";
import { composeStack, type DemoStack } from "../src/stack.js";

const PORT = 14992;
const ISSUER = `http://localhost:${PORT}`;
const tempFile = (prefix: string, name: string): string => join(mkdtempSync(join(tmpdir(), prefix)), name);
/** The controlled clock every component in this file reads (D1091). */
const CLOCK_MS = Date.parse("2026-11-02T12:00:00Z");
const EXPIRES_AT = new Date(CLOCK_MS + 30 * 86_400_000).toISOString();

describe("the shared demo composition's Resource AS redeems this AS's cross-domain grant (@spec cross-domain#origin-principal-mapping)", () => {
  let fgaBootstrap: MockInstance;
  let stack: DemoStack;
  const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;
  beforeAll(async () => {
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
      claimsFile: tempFile("cross-domain-claims-", "claims.sqlite"),
      writeReservationsFile: tempFile("cross-domain-reservations-", "write-reservations.sqlite"),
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

  it("maps the grant's issuer and the Mission's Subject, both this AS, to the local principal, and mints a local token for the SaaS estate", async () => {
    const as = stack.authServer;
    if (!as) throw new Error("the stack runs the AS");
    const issued = await issueMissionToken(
      ISSUER,
      as.agentClientJwk,
      {
        missionIntent: JSON.stringify({
          intent: { goal: "Read LedgerCloud vendors", target_resources: [CANONICAL_RESOURCE, SAAS_RESOURCE], expires_at: EXPIRES_AT },
        }),
        authorizationDetails: JSON.stringify([
          { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
          { type: "mission_resource_access", resource: SAAS_RESOURCE, actions: ["ledger:vendor.read"] },
        ]),
      },
      as.approverConsole,
    );
    const mission = decodeJwt(issued.accessToken).mission as { id: string };
    expect(stack.kernel.get(mission.id)?.subject).toEqual({ iss: ISSUER, sub: "alice" });
    as.ras.registerClient(issued.dpopJkt, TOPOLOGY.rasLocalClientId);
    const grant = await as.issueCrossDomainGrant(mission.id, issued.dpopJkt);
    expect(decodeJwt(grant.grant)).toMatchObject({ iss: ISSUER, sub: "alice" });
    await expect(as.ras.redeem(grant.grant, issued.dpopJkt)).resolves.toMatchObject({ access_token: expect.any(String) });
  });
});
