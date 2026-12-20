/**
 * @spec mission-base#exchange, mission-base#exchange-types (Stage 3 W1a,
 * D1429): a capability is enabled where the server serves it. Every
 * capability that registers the exchange grant serves the same-Mission
 * exchange beside its own operation, so Token Exchange alone is effectively
 * enabled wherever any of them is. Token Exchange alone enables no profile.
 */
import { describe, expect, it } from "vitest";
import {
  capabilityEnabled,
  EXCHANGE_TOKEN_TYPE_CAPABILITIES,
  type ProviderCapability,
  TOKEN_EXCHANGE_CAPABILITIES,
} from "../src/adapters/capabilities.js";

const set = (...c: ProviderCapability[]) => ({ capabilities: new Set<ProviderCapability>(c) });
const BASE: ProviderCapability[] = ["introspection", "revocation-propagation", "derivation-limits"];

describe("effective capabilities reflect what the server serves, including the same-Mission exchange a profile enables (@spec mission-base#exchange, Stage 3 W1a, D1429)", () => {
  it("reports Token Exchange alone enabled where it is named, where any profile registering the exchange grant is on, and in the full provider, and not where none is", () => {
    expect(capabilityEnabled(set(...BASE, "token-exchange"), "token-exchange")).toBe(true);
    const profiles = TOKEN_EXCHANGE_CAPABILITIES.filter((c) => c !== "token-exchange");
    expect(profiles.length).toBeGreaterThan(0);
    for (const profile of profiles) {
      expect(capabilityEnabled(set(...BASE, profile), "token-exchange"), profile).toBe(true);
    }
    expect(capabilityEnabled({}, "token-exchange")).toBe(true);
    expect(capabilityEnabled(set(...BASE), "token-exchange")).toBe(false);
    expect(capabilityEnabled(set(), "token-exchange")).toBe(false);
  });

  it("enables no profile, and no exchange token type, through Token Exchange alone", () => {
    for (const profile of [...TOKEN_EXCHANGE_CAPABILITIES.filter((c) => c !== "token-exchange"), ...EXCHANGE_TOKEN_TYPE_CAPABILITIES]) {
      expect(capabilityEnabled(set(...BASE, "token-exchange"), profile), profile).toBe(false);
    }
  });
});
