/**
 * @spec mission-base#lineage, mission-base#lifecycle, mission-base#creation-paths
 * (#2095, D1411): the assembly's renewal decision for a kernel a test builds,
 * from client registrations and a Mission Record policy, as `index.ts` wires
 * it. Each client is one of:
 *
 * - `refresh`: issued refresh tokens, not named by the policy.
 * - `none`: issued no refresh tokens, named with `mission:end` and exclusive
 *   control: it ends its own Missions under the explicit client-wide policy.
 * - `refresh+ends`: issued refresh tokens, named with `mission:end` and
 *   exclusive control.
 * - `neither`: issued no refresh tokens and not named: it can be given no form.
 *
 * The decision can change between creations, as a registration or the policy
 * changes across a restart, so a successor is decided under the later one.
 */
import { renewalResolver } from "../src/adapters/renewal-form.js";
import type { RecordPolicy } from "../src/adapters/mission-record.js";
import type { MissionRenewal, RenewalForm } from "../src/kernel/renewal.js";

export type ClientRenewal = "refresh" | "none" | "refresh+ends" | "neither";

/** The registrations and policy for these clients. */
export function renewalSetup(clients: Record<string, ClientRenewal>): {
  registrations: Record<string, unknown>[];
  policy: RecordPolicy;
} {
  const entries = Object.entries(clients);
  return {
    registrations: entries.map(([id, kind]) => ({
      client_id: id,
      grant_types: [
        "authorization_code",
        ...(kind === "refresh" || kind === "refresh+ends" ? ["refresh_token"] : []),
        // A client the policy names lists the client credentials grant itself.
        ...(kind === "none" || kind === "refresh+ends" ? ["client_credentials"] : []),
      ],
      token_endpoint_auth_method: "private_key_jwt",
    })),
    policy: {
      clients: entries
        .filter(([, kind]) => kind === "none" || kind === "refresh+ends")
        .map(([id]) => ({ id, scopes: ["mission:end"] as const, exclusiveControl: true })),
      operators: [{ id: "renewal-forms-stop", secret: "renewal-forms-operator-secret-0123456789", owners: entries.map(([id]) => id) }],
    },
  };
}

/** A renewal decision a test switches between creations: the kernel option `renewal`. */
export class SwitchableRenewal {
  private current: (clientId: string, predecessor?: RenewalForm) => MissionRenewal | undefined;

  constructor(clients: Record<string, ClientRenewal>) {
    this.current = SwitchableRenewal.decide(clients);
  }

  private static decide(clients: Record<string, ClientRenewal>) {
    const { registrations, policy } = renewalSetup(clients);
    return renewalResolver(registrations, policy);
  }

  /** Decide every later creation under these clients. */
  set(clients: Record<string, ClientRenewal>): void {
    this.current = SwitchableRenewal.decide(clients);
  }

  readonly resolve = (clientId: string, predecessor?: RenewalForm): MissionRenewal | undefined =>
    this.current(clientId, predecessor);
}
