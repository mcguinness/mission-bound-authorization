/**
 * @spec mission-base#requesting, mission-base#metadata, mission-base#token-response,
 * mission-base#management (#2095, D1415), Stage 2 exit criterion 1: the
 * demo's walkthrough client against a real base-only authorization server.
 * The issuance-only launcher boots the reference AS with
 * `missionLayers: "base-only"` and plain-rs, and the walkthrough runs
 * unchanged over real HTTP: it discovers `mission_supported` and no layer,
 * sends a request of the base's members only, Bob approves, the client
 * confirms the Mission by `mission_id` and `mission_expires_at`, uses it at
 * the resource server, and the operator ends it at the Mission Record
 * endpoint, after which refresh is refused. No Mission Intent travels and
 * none is recorded.
 *
 * This demonstrates scope projection, not the base alone: the requested
 * entry is the Resource Access type, the reference projects `scope` from it
 * under the OAuth binding's condition, and plain-rs authorizes on that
 * `scope`. The base-alone demonstration, with an enforcing resource server
 * and no scope projection, is Stage 3 W1a (D1422).
 */
import { describe, expect, it, vi } from "vitest";
import { PLAIN_RS_AUDIENCE, runWalkthrough, startIssuanceOnly, type WalkthroughStep } from "../src/issuance-only.js";
import { missionMetadata } from "../src/mission-confirmation.js";

const byStep = (steps: WalkthroughStep[]) => Object.fromEntries(steps.map((s) => [s.step.split(" ")[0], s]));

/** The members a layer or profile declares. */
const LAYER_MEMBERS = [
  "mission_intent_supported",
  "mission_approval_ceremony_supported",
  "mission_commitments_supported",
  "mission_derivation_supported",
  "mission_binding_profile_supported",
];

describe("the issuance-only walkthrough against a base-only authorization server, with the reference's scope projection at plain-rs (@spec mission-base#requesting, #2095, D1415, D1422)", () => {
  it("discovers mission_supported and no layer, requests a Mission with the base's members only, is approved, confirms it by mission_id, uses it and ends it at the Mission Record endpoint, after which refresh is refused; the Mission records no Intent (@spec mission-base#requesting, mission-base#metadata, mission-base#token-response, mission-base#management, #2095, D1415)", async () => {
    const deployment = await startIssuanceOnly({ introspection: false, asPort: 14693, rsPort: 14694, missionLayers: "base-only" });
    // The forms the walkthrough pushes, captured on their way to the AS.
    const original = globalThis.fetch;
    const pushed: URLSearchParams[] = [];
    const capture = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (String(input) === `${deployment.credentials.asUrl}/request`) pushed.push(new URLSearchParams(String(init?.body)));
      return original(input, init);
    });
    try {
      const { asUrl } = deployment.credentials;
      const meta = await missionMetadata(asUrl);
      expect(meta.mission_supported).toBe(true);
      expect(meta.mission_record_endpoint).toBe(`${asUrl}/missions`);
      for (const member of LAYER_MEMBERS) expect(meta, member).not.toHaveProperty(member);

      const s = byStep(await runWalkthrough(deployment.credentials));
      // The pushed request carries the base's members only: no mission_intent.
      expect(s["1."]?.status, JSON.stringify(s["1."]?.result)).toBe(201);
      expect(pushed).toHaveLength(1);
      const form = pushed[0] as URLSearchParams;
      expect(form.has("mission_intent")).toBe(false);
      expect(form.get("mission_expires_in")).toBe("86400");
      expect(JSON.parse(form.get("authorization_details") as string)).toHaveLength(1);
      expect(s["2."]?.status, JSON.stringify(s["2."]?.result)).toBe(200);
      // The code exchange: confirmed by mission_id (the walkthrough throws otherwise).
      expect(s["3."]?.status, JSON.stringify(s["3."]?.result)).toBe(200);
      const claims = s["3."]?.result.access_token_claims as Record<string, unknown>;
      expect(claims.aud).toBe(PLAIN_RS_AUDIENCE);
      const missions = deployment.as.kernel.allMissions();
      expect(missions).toHaveLength(1);
      const mission = missions[0] as unknown as Record<string, unknown>;
      expect(claims.mission).toEqual({ id: mission.id, issuer: asUrl });
      expect(mission).not.toHaveProperty("intent");
      expect(mission).not.toHaveProperty("intent_hash");
      // The Mission's authority at the resource server.
      expect(s["4."]?.status).toBe(200);
      expect(s["5."]?.status).toBe(403);
      // Ended at the Mission Record endpoint, by the identifier the client confirmed.
      expect(s["6."]?.status).toBe(204);
      expect(s["6."]?.request).toBe(`DELETE ${asUrl}/missions/${String(mission.id)} as ${deployment.credentials.operator.id}`);
      expect(deployment.as.kernel.get(String(mission.id))?.state).toBe("terminated");
      expect(s["6a."]?.status).toBe(400);
      expect(s["6a."]?.result.error).toBe("invalid_grant");
    } finally {
      capture.mockRestore();
      await deployment.close();
    }
  });
});
