/**
 * @spec runtime#input-resource-policy, authzen#runtime-denial-classification
 * `resource_policy` (#828, D429): the shipped development Resource policy
 * (`config/seed/resource-policy.json`) for the AAM nightly reconciliation's
 * Subject. The template lists `bob` as its one Subject
 * (`aamReconciliationTemplate`), so every dispatched instance reads as `bob`,
 * and the independently administered policy must entitle that read on its
 * own: a Mission never stands in for an entitlement.
 *
 * The first block reads the tuples the development bootstrap writes and runs
 * everywhere. The second evaluates them through the PDP's own Resource-policy
 * check against a live OpenFGA and is skipped when OpenFGA is unreachable;
 * CI runs it.
 */

import { INVOICES, RESOURCE_POLICY_SEED } from "@mission/demo-data";
import {
  fgaResourcePolicy,
  FgaDomainAdmin,
  issuerLocalClients,
  issuerLocalPrincipals,
  principalObject,
  type ResourcePolicy,
} from "@mission/pdp";
import { beforeAll, describe, expect, it } from "vitest";
import { developmentResourcePolicyTuples, openResourcePolicyStore, seedDevelopmentResourcePolicy } from "../src/resource-policy-store.js";

const API_URL = process.env.OPENFGA_HTTP_URL ?? "https://localhost:8080";
const KEY = process.env.OPENFGA_PRESHARED_KEY ?? "dev-preshared-key-change-me";
const CA = process.env.OPENFGA_CA_CERT;
const ISSUER = "http://localhost:4400";
const BOB = principalObject({ iss: ISSUER, sub: "bob" });
const BOB_READER = { user: BOB, relation: "authorized_reader", object: "vendor:acme" };
const BOB_MEMBER = { user: BOB, relation: "member", object: "tenant:payments-demo" };

async function reachable(): Promise<boolean> {
  try {
    if (CA) process.env.NODE_EXTRA_CA_CERTS = CA;
    return (await fetch(`${API_URL}/healthz`, { headers: { authorization: `Bearer ${KEY}` } })).ok;
  } catch {
    return false;
  }
}
const up = await reachable();
const live = up ? describe : describe.skip;
if (!up) console.warn("OpenFGA unreachable; skipping the development Resource-policy seed tests (docker compose up)");

describe("the development Resource policy's AAM Subject (@spec runtime#input-resource-policy, #828, D429)", () => {
  it("writes exactly two tuples for bob: membership of the payments tenant and authorized_reader on acme, with no payer and no globex entitlement", () => {
    const tuples = developmentResourcePolicyTuples(ISSUER, INVOICES, RESOURCE_POLICY_SEED);
    expect(tuples.filter((t) => t.user === BOB)).toEqual([BOB_MEMBER, BOB_READER]);
  });
});

live("the development Resource policy's AAM Subject against a live OpenFGA (@spec runtime#input-resource-policy, #828, D429)", () => {
  let policy: ResourcePolicy;
  let admin: FgaDomainAdmin;
  const read = (client: string, invoice: string, action = "payments:invoice.read") =>
    policy.check({ subject: { sub: "bob", iss: ISSUER }, client, action, targets: [{ type: "invoice", id: invoice }] });

  beforeAll(async () => {
    const conn = await openResourcePolicyStore({ apiUrl: API_URL, presharedKey: KEY, ...(CA ? { caCertPath: CA } : {}) }, { bootstrap: "development" });
    await seedDevelopmentResourcePolicy(conn.fga, ISSUER, INVOICES);
    policy = fgaResourcePolicy(conn.fga, { principals: issuerLocalPrincipals(ISSUER), clients: issuerLocalClients(ISSUER) });
    admin = new FgaDomainAdmin(conn.fga);
  });

  it("permits bob's read of an acme invoice through the dispatcher and through the template's Agent, and refuses a globex invoice and a payment, resource_policy", async () => {
    expect(await read("ap-agent", "inv-1")).toEqual({ allowed: true });
    expect(await read("subagent-invoice-extractor", "inv-1")).toEqual({ allowed: true });
    expect(await read("ap-agent", "inv-3")).toEqual({ allowed: false, target: { type: "invoice", id: "inv-3" } });
    expect(await read("ap-agent", "inv-1", "payments:payment.execute")).toEqual({ allowed: false, target: { type: "invoice", id: "inv-1" } });
  });

  it("refuses bob's acme read once either of his two tuples is revoked alone, and permits it again once that tuple is restored", async () => {
    for (const tuple of [BOB_MEMBER, BOB_READER]) {
      await admin.revoke([tuple]);
      expect(await read("ap-agent", "inv-1"), tuple.relation).toEqual({ allowed: false, target: { type: "invoice", id: "inv-1" } });
      await admin.grant([tuple]);
      expect(await read("ap-agent", "inv-1"), tuple.relation).toEqual({ allowed: true });
    }
  });

  it("refuses an acme read by a client the policy does not entitle, bob's entitlement unchanged", async () => {
    expect(await read("unlisted-client", "inv-1")).toEqual({ allowed: false, target: { type: "invoice", id: "inv-1" } });
  });
});
