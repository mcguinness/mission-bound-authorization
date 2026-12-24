/**
 * @spec mission-base#lineage, mission-base#lifecycle,
 * mission-base#creation-paths (#2095, D1411): the one renewal decision every
 * creation path reads, and the approval that commits it.
 *
 * - Ordinary creation: `refresh` where the registration issues refresh
 *   tokens; `none`, with an ending authorization built for that client, only
 *   where the record policy names it with `mission:end`; otherwise none, and
 *   an unregistered client gets none.
 * - A successor of a Mission that does not renew by refresh tokens is never
 *   `refresh`: `none` where its client can end it, otherwise refused. A
 *   successor of a `refresh` Mission is decided as a new Mission.
 * - A repeated approval event creates nothing and decides no form, so a
 *   later registration change does not refuse it.
 *
 * The file runs on a fixed kernel clock (D1091).
 */
import { DERIVATION_POLICY } from "@mission/demo-data";
import { type CryptoKey, generateKeyPair } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { renewalFor } from "../src/adapters/renewal-form.js";
import { renewalFromColumns } from "../src/kernel/renewal.js";
import { MissionKernel, validateMissionIntent } from "../src/index.js";
import { FIRST_DELIVERY_CLAIM_STALE_S, FirstDeliveryClaimLostError } from "../src/kernel/kernel.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";
import { renewalSetup, SwitchableRenewal } from "./renewal-forms.helper.js";

const ISS = "https://as.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const now = () => new Date("2026-07-01T00:00:00Z"); // date-literal: fixed kernel clock

let key: CryptoKey;
beforeAll(async () => {
  key = (await generateKeyPair("ES256")).privateKey;
});

const { registrations, policy } = renewalSetup({
  "c-refresh": "refresh",
  "c-none": "none",
  "c-both": "refresh+ends",
  "c-neither": "neither",
});
const registrationOf = (id: string) => registrations.find((r) => r.client_id === id);

describe("the renewal decision (@spec mission-base#lineage, mission-base#creation-paths, #2095, D1411)", () => {
  it("decides a new Mission from the registration and the explicit policy: refresh where refresh tokens are issued, none only under the policy's mission:end, and nothing for a client that can be given no form or is not registered (@spec mission-base#lineage, #2095, D1411)", () => {
    expect(renewalFor(registrationOf("c-refresh"), policy)).toEqual({ form: "refresh" });
    expect(renewalFor(registrationOf("c-both"), policy)).toEqual({ form: "refresh" });
    expect(renewalFor(registrationOf("c-none"), policy)).toEqual({ form: "none", ending: { client_id: "c-none", breadth: "client-wide" } });
    expect(renewalFor(registrationOf("c-neither"), policy)).toBeUndefined();
    expect(renewalFor(undefined, policy)).toBeUndefined();
    // Without a Mission Record policy no client can end a Mission without a refresh token.
    expect(renewalFor(registrationOf("c-none"), undefined)).toBeUndefined();
    // The policy names the client, but its own registration does not permit
    // the client credentials grant that obtains the endpoint token.
    const withoutGrant = { ...registrationOf("c-none"), grant_types: ["authorization_code"] };
    expect(renewalFor(withoutGrant, policy)).toBeUndefined();
  });

  it("never gives a successor of a none Mission the refresh form: none where its client can end it, even when issued refresh tokens, otherwise nothing; a successor of a refresh Mission is decided as a new one (@spec mission-base#creation-paths, #2095, D1411)", () => {
    for (const prior of ["none", "grant"] as const) {
      expect(renewalFor(registrationOf("c-both"), policy, prior)).toEqual({ form: "none", ending: { client_id: "c-both", breadth: "client-wide" } });
      expect(renewalFor(registrationOf("c-none"), policy, prior)).toEqual({ form: "none", ending: { client_id: "c-none", breadth: "client-wide" } });
      expect(renewalFor(registrationOf("c-refresh"), policy, prior)).toBeUndefined();
      expect(renewalFor(registrationOf("c-neither"), policy, prior)).toBeUndefined();
    }
    for (const id of ["c-refresh", "c-both", "c-none", "c-neither"]) {
      expect(renewalFor(registrationOf(id), policy, "refresh"), id).toEqual(renewalFor(registrationOf(id), policy));
    }
  });
});

describe("a stored ending authorization (@spec mission-base#lifecycle, #2095, D1411)", () => {
  it("reads with its recorded breadth, reads a row stored without one as client-wide, and refuses any other breadth (@spec mission-base#lifecycle, #2095, D1411)", () => {
    expect(renewalFromColumns("none", JSON.stringify({ client_id: "c", breadth: "client-wide" }))).toEqual({
      form: "none",
      ending: { client_id: "c", breadth: "client-wide" },
    });
    expect(renewalFromColumns("none", JSON.stringify({ client_id: "c" }))).toEqual({
      form: "none",
      ending: { client_id: "c", breadth: "client-wide" },
    });
    expect(() => renewalFromColumns("none", JSON.stringify({ client_id: "c", breadth: "resource-owner" }))).toThrow(/not readable/);
  });
});

describe("a repeated approval event (@spec mission-base#creation-paths, #2095, D1411)", () => {
  it("returns the Mission the event created, with the form decided then, though the client could be given no form now (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const renewal = new SwitchableRenewal({ "ap-agent": "none" });
    const kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["ap-agent"], ["bob"]),
      statusKey: key,
      statusKid: "as-status",
      now,
      renewal: renewal.resolve,
    });
    const input = {
      intent: validateMissionIntent(JSON.stringify({ goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT })),
      proposedAuthority: [
        { type: "mission_resource_access" as const, resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
      ],
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-renewal-repeat",
    };
    const first = kernel.approve(input);
    expect(kernel.renewalOf(first.id)).toEqual({ form: "none", ending: { client_id: "ap-agent", breadth: "client-wide" } });
    renewal.set({ "ap-agent": "neither" });
    expect(() => kernel.approve({ ...input, approvalEventId: "apev-renewal-new" })).toThrow(/receives no refresh token/);
    const again = kernel.approve(input);
    expect(again.id).toBe(first.id);
    expect(kernel.allMissions()).toHaveLength(1);
    expect(kernel.renewalOf(first.id)).toEqual({ form: "none", ending: { client_id: "ap-agent", breadth: "client-wide" } });
  });
});

describe("the first response of a none Mission, claimed in the kernel (@spec mission-base#lineage, #2095, D1411)", () => {
  /** A kernel on a clock the test moves, every Mission of ap-agent `none`, and an approval under `event`. */
  const setUp = () => {
    const clock = { ms: Date.parse("2026-07-01T00:00:00Z") }; // date-literal: fixed kernel clock
    const kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["ap-agent"], ["bob"]),
      statusKey: key,
      statusKid: "as-status",
      now: () => new Date(clock.ms),
      renewal: new SwitchableRenewal({ "ap-agent": "none" }).resolve,
    });
    const approve = (event: string) =>
      kernel.approve({
        intent: validateMissionIntent(JSON.stringify({ goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT })),
        proposedAuthority: [
          { type: "mission_resource_access" as const, resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
        ],
        subject: { iss: ISS, sub: "alice" },
        approver: { iss: ISS, sub: "bob" },
        clientId: "ap-agent",
        approvalEventId: event,
      });
    return { clock, kernel, approve };
  };
  const response = { access_token: "token-a", authorization_details: [] };
  const claimOf = (c: ReturnType<MissionKernel["claimFirstDelivery"]>) => (c as { claim: string }).claim;

  it("one claim mints: a second sees it in progress, then the recorded response; a released claim can be claimed again; the client and Dispatcher channels are apart (@spec mission-base#lineage, #2095, D1411)", () => {
    const { kernel, approve } = setUp();
    const a = approve("apev-first-delivery-a");
    const first = kernel.claimFirstDelivery(a.id, "client");
    expect(first.kind).toBe("claimed");
    expect(kernel.claimFirstDelivery(a.id, "client")).toEqual({ kind: "in-progress" });
    expect(kernel.claimFirstDelivery(a.id, "dispatcher").kind).toBe("claimed");
    kernel.fenceFirstDelivery(a.id, "client", claimOf(first));
    kernel.recordFirstDelivery(a.id, "client", claimOf(first), { response, jkt: "jkt-a", exp: 1_900_000_000 });
    expect(kernel.claimFirstDelivery(a.id, "client")).toEqual({ kind: "delivered", response, jkt: "jkt-a", exp: 1_900_000_000 });
    const b = approve("apev-first-delivery-b");
    kernel.releaseFirstDelivery(b.id, "client", claimOf(kernel.claimFirstDelivery(b.id, "client")));
    expect(kernel.claimFirstDelivery(b.id, "client").kind).toBe("claimed");
  });

  it("a claim still uncounted past the stale bound is taken over, and its slow holder's fenced count then fails, counting nothing; a counted claim is never taken over, so no takeover leaves two counted derivations (@spec mission-base#lineage, #2095, D1411)", () => {
    const { clock, kernel, approve } = setUp();
    const slow = approve("apev-first-delivery-slow");
    const held = kernel.claimFirstDelivery(slow.id, "client");
    clock.ms += (FIRST_DELIVERY_CLAIM_STALE_S - 1) * 1000;
    expect(kernel.claimFirstDelivery(slow.id, "client")).toEqual({ kind: "in-progress" });
    clock.ms += 1000;
    const takenOver = kernel.claimFirstDelivery(slow.id, "client");
    expect(takenOver.kind).toBe("claimed");
    // The slow holder reaches its count: the fence refuses it, and nothing is counted.
    expect(() => kernel.gateDerivation(slow.id, () => kernel.fenceFirstDelivery(slow.id, "client", claimOf(held)))).toThrow(
      FirstDeliveryClaimLostError,
    );
    expect(kernel.get(slow.id)?.derivation_count).toBe(0);
    // The new holder counts once.
    kernel.gateDerivation(slow.id, () => kernel.fenceFirstDelivery(slow.id, "client", claimOf(takenOver)));
    expect(kernel.get(slow.id)?.derivation_count).toBe(1);
    // A counted claim is never taken over, however long it stays unrecorded.
    clock.ms += 10 * FIRST_DELIVERY_CLAIM_STALE_S * 1000;
    expect(kernel.claimFirstDelivery(slow.id, "client")).toEqual({ kind: "in-progress" });
    expect(kernel.get(slow.id)?.derivation_count).toBe(1);
  });
});
