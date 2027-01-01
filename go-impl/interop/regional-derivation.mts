import { deepStrictEqual, ok } from "node:assert";
import { readFileSync } from "node:fs";
import { deriveAuthoritySet } from "./src/kernel/derive.js";
import { IntentError } from "./src/kernel/intent.js";

const [reference, dir] = process.argv.slice(2);
if (reference !== "frozen" && reference !== "current") throw Error("unknown reference");
const read = (file: string) => JSON.parse(readFileSync(`${dir}/${file}`, "utf8"));
const { intent, proposal } = read("regions.json");
const { entries, cases } = read("regional-derivation.json");
const expand = (keys: string) => Array.from(keys, key => {
  ok(Object.hasOwn(entries, key), key);
  return structuredClone(entries[key]);
});
deepStrictEqual(expand("EW"), proposal);
deepStrictEqual(cases.length, 13);
deepStrictEqual(new Set(cases.map((c: { name: string }) => c.name)).size, cases.length);
for (const c of cases) {
  const policy = { policy_version: "regional", ceiling: expand(c.ceiling) };
  const input = c.proposal === undefined ? undefined : expand(c.proposal);
  let result;
  try {
    result = deriveAuthoritySet(structuredClone(intent), policy, input);
  } catch (e) {
    if (c.want !== "no-overlap" || !(e instanceof IntentError)) throw e;
    deepStrictEqual(e.code, "invalid_authorization_details", c.name);
    continue;
  }
  deepStrictEqual(result, expand(c.want), c.name);
}
console.log(reference, cases.length, "regional derivation cases checked");
