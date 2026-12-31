#!/usr/bin/env node
// The advertisement gate: for each Mission metadata member the reference
// authorization server can advertise, every authorization-server row of the
// member's document that applies under the reference's claimed capabilities,
// with strength MUST, MUST NOT or stated, is tested in the conformance ledger.
// The claims are checked in (reference-claims.json), so no run can omit one
// (D1438). scripts/check-family-manifest.mjs runs this gate as its check (ac)
// on every push and pull request. Dependency-free (Node core only).
//
// Usage: node scripts/check-advertisement-gate.mjs [-v] [--claims=PATH] [--manifest=PATH]
//
// Exits 1 with a message per finding on any of:
//   (a) claims shape   - the claims file lacks a `verified_capabilities` object of
//                        string values or a `configuration` array of strings
//   (b) claims drift   - the provider capabilities it maps differ from
//                        MISSION_BASE_VERIFIED_CAPABILITIES in the reference's
//                        capabilities.ts, or that list cannot be read
//   (c) unknown claim  - a claimed ledger capability gates no row in the ledger
//   (d) open row       - an applicable MUST, MUST NOT or stated
//                        authorization-server row of an advertised member is
//                        not tested
//
// The commitment construction rows (the Commitments document's construction
// sections, or the Anchors document's rows) count for every member whose
// document uses the construction. Applicable rows of other roles that are not
// tested are reported for information: this gate covers the authorization
// server's advertisement only.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ANC = 'draft-mcguinness-oauth-mission-anchors.md';
const COM = 'draft-mcguinness-oauth-mission-commitments.md';
const CONSTRUCTION_ANCHORS = new Set(['construction', 'canonicalization', 'algorithm', 'other-commitments', 'namespace']);
const MEMBERS = {
  mission_supported: 'draft-mcguinness-oauth-mission-base.md',
  mission_intent_supported: 'draft-mcguinness-oauth-mission-intent.md',
  mission_approval_ceremony_supported: 'draft-mcguinness-oauth-mission-approval-ceremony.md',
  mission_commitments_supported: COM,
  mission_derivation_supported: 'draft-mcguinness-oauth-mission-derivation.md',
  mission_binding_profile_supported: 'draft-mcguinness-oauth-mission-binding-profile.md',
};
const USES_CONSTRUCTION = new Set(['mission_intent_supported', 'mission_commitments_supported', 'mission_derivation_supported']);
const STRICT = new Set(['MUST', 'MUST NOT', 'stated']);

/**
 * Runs the gate against `root`'s ledger and claims, or the files named.
 * Returns the report lines and the findings; no finding means the gate holds.
 */
export function validateAdvertisementGate(root, { claimsPath, manifestPath } = {}) {
  const report = [];
  const errors = [];
  const manifest = JSON.parse(fs.readFileSync(manifestPath ?? path.join(root, 'conformance-manifest.json'), 'utf8'));
  const claimsFile = JSON.parse(fs.readFileSync(claimsPath ?? path.join(root, 'reference-claims.json'), 'utf8'));

  // (a) shape
  const verified = claimsFile.verified_capabilities;
  const configuration = claimsFile.configuration;
  if (
    !verified ||
    typeof verified !== 'object' ||
    Array.isArray(verified) ||
    !Object.values(verified).every((v) => typeof v === 'string') ||
    !Array.isArray(configuration) ||
    !configuration.every((v) => typeof v === 'string')
  ) {
    errors.push('claims shape: `verified_capabilities` must map provider capabilities to ledger capabilities, and `configuration` must list ledger capabilities');
    return { report, errors };
  }

  // (b) drift against the reference's verified list
  const source = fs.readFileSync(path.join(root, 'src/services/authorization-server/src/adapters/capabilities.ts'), 'utf8');
  const list = /export const MISSION_BASE_VERIFIED_CAPABILITIES\b[^=]*=\s*\[([^\]]*)\]/.exec(source);
  if (!list) errors.push('claims drift: MISSION_BASE_VERIFIED_CAPABILITIES not found in capabilities.ts');
  else {
    const code = [...list[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort();
    const mapped = Object.keys(verified).sort();
    if (JSON.stringify(code) !== JSON.stringify(mapped))
      errors.push(`claims drift: capabilities.ts verifies [${code.join(', ')}], the claims file maps [${mapped.join(', ')}]`);
  }

  const claims = new Set([...Object.values(verified), ...configuration]);

  // (c) every claim gates some row
  const named = new Set();
  for (const r of manifest.requirements) {
    const a = r.applicability ?? {};
    for (const c of [a.capability, ...(a.all_of ?? []), ...(a.any_of ?? [])]) if (c) named.add(c);
  }
  for (const c of claims) if (!named.has(c)) errors.push(`unknown claim: ${c} gates no row in the ledger`);

  // (d) the gate
  const applies = (r) => {
    const a = r.applicability;
    if (a.kind === 'unconditional') return true;
    if (a.kind === 'capability') return claims.has(a.capability);
    if (a.any_of) return a.any_of.some((c) => claims.has(c));
    return a.all_of.every((c) => claims.has(c));
  };
  const isConstruction = (r) => r.spec === ANC || (r.spec === COM && CONSTRUCTION_ANCHORS.has(r.anchor));
  const construction = manifest.requirements.filter((r) => isConstruction(r) && r.role === 'AS' && applies(r));
  report.push(`claims: ${[...claims].sort().join(', ')}`);
  for (const [member, spec] of Object.entries(MEMBERS)) {
    let rows = manifest.requirements.filter((r) => r.spec === spec && r.role === 'AS' && applies(r) && !isConstruction(r));
    if (USES_CONSTRUCTION.has(member)) rows = rows.concat(construction);
    const strict = rows.filter((r) => STRICT.has(r.strength));
    const open = strict.filter((r) => r.coverage !== 'tested');
    report.push(`${member}: MUST, MUST NOT and stated rows ${strict.length}, open ${open.length}`);
    for (const r of open) errors.push(`open row: ${member} needs ${r.id} (${r.coverage})`);
    const other = manifest.requirements.filter(
      (r) => r.spec === spec && !['AS', 'specification'].includes(r.role) && applies(r) && r.coverage !== 'tested',
    );
    for (const r of other) report.push(`  information, not gated here: ${r.id} (${r.role}, ${r.strength}) is ${r.coverage}`);
  }
  report.push(`construction rows: ${construction.length}`);
  return { report, errors };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const arg = (name) => process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=').slice(1).join('=');
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const { report, errors } = validateAdvertisementGate(root, { claimsPath: arg('claims'), manifestPath: arg('manifest') });
  const verbose = process.argv.includes('-v');
  for (const line of report) if (verbose || !line.startsWith('  information')) console.log(line);
  if (errors.length) {
    for (const e of errors) console.error(e);
    process.exit(1);
  }
  console.log('advertisement gate OK');
}
