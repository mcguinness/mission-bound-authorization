// Run inside each TS export. The helper also receives programmatic inputs
// that could never pass proposal intake. Assert the two boundaries separately.
import { deepStrictEqual, ok, throws } from "node:assert";
import { readFileSync } from "node:fs";
import { deriveAuthoritySet } from "./src/kernel/derive.js";
import { IntentError, validateAuthorityProposal } from "./src/kernel/intent.js";
import type { AuthorityEntry } from "./src/kernel/types.js";

const [reference, dir] = process.argv.slice(2);
if (reference !== "frozen" && reference !== "current") throw Error("unknown reference");
const { entries, cases } = JSON.parse(readFileSync(dir + "/derivation.json", "utf8"));
const expand = (names: string[]): AuthorityEntry[] => names.map((name) => {
  ok(Object.hasOwn(entries, name), "unknown entry " + name);
  return structuredClone(entries[name]);
});
const intent = {
  goal: "Compare invoices", target_resources: ["https://api.acme.example/billing"],
  expires_at: "2099-01-01T00:00:00Z",
};
const refusal = (code: string) => (error: unknown) => error instanceof IntentError && error.code === code;
deepStrictEqual(cases.length, 36);
deepStrictEqual(new Set(cases.map((c: { name: string }) => c.name)).size, cases.length);
for (const test of cases) {
  const proposal = test.proposal === undefined ? undefined : expand(test.proposal);
  const ceiling = expand(test.ceiling);
  if (proposal !== undefined) {
    const parse = () => validateAuthorityProposal(JSON.stringify(proposal), intent.target_resources);
    const code = test[reference + "IntakeError"];
    if (code) throws(parse, refusal(code), test.name);
    else deepStrictEqual(parse(), proposal, test.name);
  }
  const derive = () => deriveAuthoritySet(intent, { ceiling }, proposal);
  const expected = test[reference];
  if (typeof expected === "string") throws(derive, refusal(expected), test.name);
  else deepStrictEqual(derive(), expand(expected), test.name);
  deepStrictEqual(ceiling, expand(test.ceiling), test.name);
  if (proposal !== undefined) deepStrictEqual(proposal, expand(test.proposal), test.name);
}
console.log(reference, cases.length, "authority derivation cases checked");
