// Run inside an isolated TS export. Exercise the real submission parser.
import { deepStrictEqual } from "node:assert";
import { readFileSync } from "node:fs";
import { IntentError, validateAuthorityProposal } from "./src/kernel/intent.js";

const [reference, dir] = process.argv.slice(2);
if (reference !== "frozen" && reference !== "current") throw Error("unknown reference");
const read = (file: string) => JSON.parse(readFileSync(dir + "/" + file, "utf8"));
const vendor = read("vendor-records.json");
// The TS extension point takes an application validator. Keep this independent
// of the Go CEL policy so changes to either implementation are observable.
const types = {
  [vendor.type]: {
    metadata: { schema: vendor.schema, version: "1", description: "Tenant-scoped vendor reads" },
    validate(e: Record<string, unknown>) {
      if (typeof e.resource !== "string" || e.resource_match !== "exact" ||
          !Array.isArray(e.actions) || e.actions.length !== 1 ||
          e.actions[0] !== "ledger:vendor.read" || e.tenant_id !== "acme") {
        return "invalid vendor read";
      }
    },
  },
};
const cases = read("submissions.json");
const targets = ["http://localhost:4403/mcp"];
for (const test of cases) {
  const expected = test[reference];
  const wire = JSON.stringify(test.proposal);
  let result = "accept";
  try {
    const parsed = reference === "frozen"
      ? validateAuthorityProposal(wire, targets)
      : validateAuthorityProposal(wire, targets, types);
    deepStrictEqual(parsed, test.proposal, test.name);
  } catch (error) {
    if (!(error instanceof IntentError)) throw error;
    result = "reject";
    const expectedError = test[reference + "Error"];
    if (error.code !== expectedError) {
      console.error(reference, test.name, "expected", expectedError, "got", error.code, error.message);
      process.exitCode = 1;
    }
  }
  if (result !== (expected === "ts-only" ? "accept" : expected)) {
    console.error(reference, test.name, "expected", expected, "got", result);
    process.exitCode = 1;
  }
  if (expected === "ts-only") console.log("Known gap with configured Go:", test.name);
}
console.log(reference, cases.length, "submission cases checked");
