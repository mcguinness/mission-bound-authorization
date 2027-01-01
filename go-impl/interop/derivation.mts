import { deepStrictEqual, ok } from "node:assert";
import { readFileSync } from "node:fs";
import { deriveAuthoritySet } from "./src/kernel/derive.js";
import { IntentError } from "./src/kernel/intent.js";

const dir = process.argv[2];
const read = (file: string) => JSON.parse(readFileSync(`${dir}/${file}`, "utf8"));
const { intent, proposal } = read("regions.json");
const { entries, cases } = read("derivation.json");
const expand = (keys: string) => Array.from(keys, key => {
  ok(Object.hasOwn(entries, key), key);
  return structuredClone(entries[key]);
});
deepStrictEqual(expand("EW"), proposal);
ok(cases.length);
for (const c of cases) {
  const policy = { policy_version: "regional", ceiling: expand(c.ceiling) };
  const input = c.proposal === undefined ? undefined : expand(c.proposal);
  let result;
  try {
    result = deriveAuthoritySet(structuredClone(intent), policy, input);
  } catch (e) {
    if (c.want !== "no-overlap" || !(e instanceof IntentError)) throw e;
    deepStrictEqual(e.code, "invalid_authorization_details", c.name);
    console.log(c.name, "derive:", e.code);
    continue;
  }
  deepStrictEqual(result, expand(c.want), c.name);
  console.log(c.name, "derive:", c.want);
}
