// Run inside an isolated TS export. Exercise the real submission parser.
import { deepStrictEqual, throws } from "node:assert";
import { readFileSync } from "node:fs";
import { authorizationDetailsTypesMetadata } from "./src/kernel/authorization-details-metadata.js";
import { intentHash, proposalHash } from "@mission/core";
import { IntentError, validateAuthorityProposal, validateMissionIntent } from "./src/kernel/intent.js";

const [reference, dir] = process.argv.slice(2);
if (reference !== "frozen" && reference !== "current") throw Error("unknown reference");
const read = (file: string) => JSON.parse(readFileSync(dir + "/" + file, "utf8"));
// A retained value can still be hashed after its member leaves new intake.
const presence = read("intent-presence.json");
deepStrictEqual(presence.cases.map((c: { name: string }) => c.name), ["omitted", "empty", "populated", "null"]);
const invalidRequest = (e: unknown) => e instanceof IntentError && e.code === "invalid_request";
for (const { name, intent, hash } of presence.cases) {
  deepStrictEqual(intentHash(presence.issuer, intent), hash, name);
  const parse = () => validateMissionIntent(JSON.stringify(intent), { now: new Date("2026-01-01T00:00:00Z") });
  if (name === "null" || (reference === "current" && name !== "omitted")) {
    throws(parse, invalidRequest, name);
  } else {
    deepStrictEqual(parse(), intent, name);
  }
}
const resources = presence.cases[0].intent.target_resources;
deepStrictEqual(validateAuthorityProposal(" [ ] ", resources), []);
deepStrictEqual(proposalHash(presence.issuer, []), presence.emptyProposalHash);
for (const raw of ["", "null", "["]) {
  throws(() => validateAuthorityProposal(raw, resources), invalidRequest, JSON.stringify(raw));
}
if (reference === "current") {
  // Exercise the resolver alone. A hashable [] need not be a valid stored proposal.
  const { resolvedAnchors, AnchorMismatchError } = await import("./src/kernel/anchors.js");
  const { intent, hash } = presence.cases[2];
  const entry = { type: "mission_resource_access", resource: resources[0], actions: ["payments:invoice.read"] };
  const record = Object.freeze({ issuer: presence.issuer, intent, authority_set: [entry] });
  const implied = resolvedAnchors(record);
  deepStrictEqual(implied.intent_hash, hash);
  deepStrictEqual(Object.hasOwn(implied, "proposal_hash"), false);
  deepStrictEqual(resolvedAnchors({ ...record, proposed_authority: [] }).proposal_hash, presence.emptyProposalHash);
  throws(() => resolvedAnchors({ ...record, intent_hash: presence.cases[0].hash }), AnchorMismatchError);
  throws(() => resolvedAnchors({ ...record, proposal_hash: presence.emptyProposalHash }), AnchorMismatchError);
  console.log("current implied anchors checked");
}
console.log(reference, "Intent and proposal presence checked");

const vendor = read("vendor-records.json");
// The TS extension point takes an application validator. Keep this independent
// of the Go CEL policy so changes to either implementation are observable.
const types = {
  [vendor.type]: {
    metadata: { schema: vendor.schema, version: vendor.version, description: vendor.description },
    validate(e: Record<string, unknown>) {
      if (typeof e.resource !== "string" || e.resource_match !== "exact" ||
          !Array.isArray(e.actions) || e.actions.length !== 1 ||
          e.actions[0] !== "ledger:vendor.read" || e.tenant_id !== "acme") {
        return "invalid vendor read";
      }
    },
  },
};
// The frozen parser predates deployment-defined registrations.
if (reference === "current") {
  const { deploymentTypesViolation } = await import("./src/kernel/authorization-details-metadata.js");
  const definition = types[vendor.type];
  for (const [name, type, metadata, accepted] of [
    ["additional", vendor.type, definition.metadata, true],
    ["empty", "", definition.metadata, false],
    ["reserved", "mission_resource_access", definition.metadata, false],
    ["transformation", vendor.type, { ...definition.metadata, mission_transformation_capabilities: {} }, false],
  ] as const) {
    const violation = deploymentTypesViolation({ [type]: { ...definition, metadata } });
    deepStrictEqual(violation === undefined, accepted, name);
  }
  console.log("current 4 registration cases checked");
  const regions = read("regions.json");
  deepStrictEqual(validateAuthorityProposal(JSON.stringify(regions.proposal), regions.intent.target_resources), regions.proposal);
  console.log("current east and west proposal checked");
  const uris = read("submission-uris.json");
  for (const { resource, accepted } of uris) {
    const proposal = [{ type: "mission_resource_access", resource, actions: ["inspect"] }];
    try {
      deepStrictEqual(validateAuthorityProposal(JSON.stringify(proposal), [resource]), proposal);
      deepStrictEqual(accepted, true, resource);
    } catch (error) {
      if (!(error instanceof IntentError) || accepted) throw error;
      deepStrictEqual(error.code, "invalid_authorization_details", resource);
    }
  }
  console.log("current", uris.length, "Resource Access URI cases checked");
}
const resourceType = "mission_resource_access";
const metadata = reference === "frozen"
  ? authorizationDetailsTypesMetadata()
  : authorizationDetailsTypesMetadata(undefined, types);
const expectedKeys = reference === "frozen" ? [resourceType] : [resourceType, vendor.type];
deepStrictEqual(Object.keys(metadata).sort(), expectedKeys.sort());
deepStrictEqual(metadata[resourceType].version, "1");
deepStrictEqual(Boolean(metadata[resourceType].description), true);
deepStrictEqual(metadata[resourceType].schema.required, ["type", "resource", "actions"]);
if (reference === "current") {
  deepStrictEqual(metadata[vendor.type], types[vendor.type].metadata);
  deepStrictEqual(metadata[vendor.type].schema.$defs, { readActions: { const: ["ledger:vendor.read"] } });
}
console.log(reference, "metadata checked", expectedKeys);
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
    for (const entry of parsed) deepStrictEqual(Object.hasOwn(metadata, entry.type), true, test.name);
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
