/**
 * @spec runtime#input-resource-policy, authzen#runtime-denial-classification
 * `resource_policy` (#828, D429, D1498): the shipped development Resource
 * policy (`config/seed/resource-policy.json`) for the Subjects the demo's
 * templates list. The AAM nightly reconciliation lists `alice`, for whom Bob
 * consents (`aamReconciliationTemplate`), and the boot-seeded read-only
 * reconciliation lists `bob` (`demoReconciliationTemplate`), so their
 * instances read as `alice` and `bob`. The independently administered policy
 * must entitle each read on its own: a Mission never stands in for an
 * entitlement.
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
const ALICE = principalObject({ iss: ISSUER, sub: "alice" });
const ALICE_READER = { user: ALICE, relation: "authorized_reader", object: "vendor:acme" };
const ALICE_MEMBER = { user: ALICE, relation: "member", object: "tenant:payments-demo" };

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

describe("the development Resource policy's AAM Subject, alice (@spec runtime#input-resource-policy, #828, D429, D1498)", () => {
  it("entitles alice on her own to the AAM read: membership of the payments tenant and authorized_reader on acme are among her tuples", () => {
    const tuples = developmentResourcePolicyTuples(ISSUER, INVOICES, RESOURCE_POLICY_SEED);
    expect(tuples.filter((t) => t.user === ALICE)).toEqual(expect.arrayContaining([ALICE_MEMBER, ALICE_READER]));
  });
});

describe("the development Resource policy's read-only reconciliation Subject, bob (@spec runtime#input-resource-policy, #828, D429)", () => {
  it("writes exactly two tuples for bob: membership of the payments tenant and authorized_reader on acme, with no payer and no globex entitlement", () => {
    const tuples = developmentResourcePolicyTuples(ISSUER, INVOICES, RESOURCE_POLICY_SEED);
    expect(tuples.filter((t) => t.user === BOB)).toEqual([BOB_MEMBER, BOB_READER]);
  });
});

live("the development Resource policy's template Subjects against a live OpenFGA (@spec runtime#input-resource-policy, #828, D429, D1498)", () => {
  let policy: ResourcePolicy;
  let admin: FgaDomainAdmin;
  const read = (client: string, invoice: string, action = "payments:invoice.read", sub = "bob") =>
    policy.check({ subject: { sub, iss: ISSUER }, client, action, targets: [{ type: "invoice", id: invoice }] });

  beforeAll(async () => {
    const conn = await openResourcePolicyStore({ apiUrl: API_URL, presharedKey: KEY, ...(CA ? { caCertPath: CA } : {}) }, { bootstrap: "development" });
    await seedDevelopmentResourcePolicy(conn.fga, ISSUER, INVOICES);
    policy = fgaResourcePolicy(conn.fga, { principals: issuerLocalPrincipals(ISSUER), clients: issuerLocalClients(ISSUER) });
    admin = new FgaDomainAdmin(conn.fga);
  });

  it("permits alice's AAM read of an acme invoice through the dispatcher and through the template's Agent, resource_policy", async () => {
    expect(await read("ap-agent", "inv-1", "payments:invoice.read", "alice")).toEqual({ allowed: true });
    expect(await read("subagent-invoice-extractor", "inv-1", "payments:invoice.read", "alice")).toEqual({ allowed: true });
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
