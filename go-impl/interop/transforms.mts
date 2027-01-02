// Run from services/authorization-server in an isolated source export.
import { deepStrictEqual, throws } from "node:assert";
import * as derivation from "./src/kernel/derive.js";
import { IntentError } from "./src/kernel/intent.js";
import type { AuthorityEntry, MissionIntent } from "./src/kernel/types.js";

const reference = process.argv[2];
if (reference !== "frozen" && reference !== "current") throw Error("unknown reference");
const resource = "https://ledger.example.test/accounts";
const intent = { target_resources: [resource] } as MissionIntent;
const proposal: AuthorityEntry = {
  type: "mission_resource_access", resource, actions: ["read", "write"], resource_match: "exact",
};
const narrowed: AuthorityEntry = { type: "mission_resource_access", resource, actions: ["read"] };
const invalidDetails = (error: unknown) =>
  error instanceof IntentError && error.code === "invalid_authorization_details";

const vendorType = "vendor_account";
const vendor = { type: vendorType, resource, actions: ["read"], account: { region: "eu", id: 7 } };
const reordered = { account: { id: 7, region: "eu" }, actions: ["read"], resource, type: vendorType };
const changed = { ...reordered, account: { ...reordered.account, id: 8 } };
const asEntry = (entry: typeof vendor | typeof reordered) => entry as unknown as AuthorityEntry;
const policy = { ceiling: [narrowed] };

if (reference === "frozen") {
  // The old entry point always intersects and rebuilds the built-in shape.
  deepStrictEqual(derivation.deriveAuthoritySet(intent, policy, [proposal]), [narrowed]);
  for (const candidate of [reordered, changed]) {
    deepStrictEqual(
      derivation.deriveAuthoritySet(intent, { ceiling: [asEntry(vendor)] }, [asEntry(candidate)]),
      [narrowed],
    );
  }
} else {
  const { deriveAuthoritySetWithProvenance } = derivation;
  const { NARROWING_IN_FULL, NARROWING_UNDECLARED } = await import("@mission/core");
  const derive = (
    candidate: AuthorityEntry,
    ceiling: AuthorityEntry,
    declaration = NARROWING_IN_FULL,
    types?: Parameters<typeof deriveAuthoritySetWithProvenance>[7],
  ) => deriveAuthoritySetWithProvenance(
    intent, { ceiling: [ceiling] }, [candidate], undefined, undefined, undefined, declaration, types,
  ).entries;

  deepStrictEqual(derive(proposal, narrowed), [narrowed]);
  throws(() => derive(proposal, narrowed, NARROWING_UNDECLARED), invalidDetails);
  deepStrictEqual(derive(proposal, { ...proposal }, NARROWING_UNDECLARED), [proposal]);
  throws(() => derive({ ...narrowed, resource_match: "exact" }, narrowed, NARROWING_UNDECLARED), invalidDetails);

  const types = {
    [vendorType]: {
      metadata: { schema: {}, version: "1", description: "Vendor accounts" },
      validate(entry: Record<string, unknown>) {
        const account = entry.account as { id?: unknown; region?: unknown } | undefined;
        return typeof account?.id === "number" && account.region === "eu" ? undefined : "invalid account";
      },
    },
  };
  deepStrictEqual(derive(asEntry(reordered), asEntry(vendor), NARROWING_IN_FULL, types), [reordered]);
  throws(() => derive(asEntry(changed), asEntry(vendor), NARROWING_IN_FULL, types), invalidDetails);
}
console.log(reference, "programmatic authority derivation transform cases checked");
