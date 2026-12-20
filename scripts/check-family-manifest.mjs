#!/usr/bin/env node
// Validates family-manifest.json against the drafts on disk, DRAFTS.md,
// README.md, and draft-mcguinness-mission-architecture.md. Dependency-free
// (Node core only).
//
// Usage: node scripts/check-family-manifest.mjs
//
// Exits 1 with a message per finding on any of:
//   (a) inventory drift       - a draft-*.md on disk not in the manifest, or vice versa
//   (b) category mismatch     - a draft's front-matter `category:` != manifest `category`
//   (c) drafts-catalog gap    - a draft not named under DRAFTS.md's "The documents" prose
//                                section (its presence in DRAFTS.md's generated index is
//                                covered by the freshness check (l), not repeated here)
//   (d) architecture map gap  - a draft not named in the architecture's Mission Document Map
//   (e) verbs                 - the manifest's top-level `verbs` enum is empty, non-string-valued,
//                                or has a duplicate entry; or a draft's `verbs` is not a
//                                non-empty, duplicate-free array drawn from that enum
//   (f) draft copy            - a draft's `title`, `summary`, or `pull_when` is missing, empty,
//                                or not a string, or its `summary` is a bare maturity word
//   (g) reference stacks      - the manifest's top-level `reference_stacks` object (a transcription
//                                of the Architecture's four cumulative stacks in their OAuth
//                                realization) is missing a stack, has a malformed `contains` chain
//                                (self-reference, cycle, or not exactly one root), lacks the root's
//                                pinned `binding` or the Runtime-Enforced stack's `freshness_one_of`
//                                alternatives, lists an `adds`/`freshness_one_of` entry that is not
//                                a manifest slug (a `core:` freshness entry names a binding facility
//                                and is allowed), or names a stack whose `architecture_name` no
//                                longer appears in the architecture document (rename tripwire)
//   (h) maintenance enum      - a draft's `maintenance` is not one of the manifest's declared
//                                `maintenance_classes`
//   (i) maintenance evidence  - a draft whose `maintenance` is "active-experimental" is missing
//                                a non-empty `maintenance_owner`, or its `maintenance_review_after`
//                                is not a YYYY-MM-DD date string
//   (j) external-pins shape   - notes/external-pins.json fails structural validation
//                                (see scripts/check-external-pins.mjs)
//   (k) bundle-manifest       - a notes/bundle-manifest.*.json file fails structural or
//                                registry cross-reference validation, including consuming
//                                a "pending" external pin (see scripts/check-bundle-manifest.mjs)
//   (l) drafts-index          - DRAFTS.md's generated index or family-counts block is stale
//                                against the manifest and conformance ledger (see
//                                scripts/generate-drafts-index.mjs --check; reference-stacks is
//                                (v), README.md's binding-packages block is (u), and (r) holds
//                                that no draft carries a Status section), or a draft's `spec_maturity` has no
//                                display word for the index
//   (m) readme-curated        - README.md does not link DRAFTS.md and DEPENDENCIES.md, a
//                                backtick-quoted `draft-...` token in README.md is not a
//                                manifest slug, an editor's-copy link (#go.<slug>.html) in
//                                README.md or DRAFTS.md targets a slug that is not a manifest
//                                draft, or either file hand-types a document count ("42-document",
//                                "6 documents") outside a generated block. README's structure is
//                                otherwise unvalidated: it is curated prose, and the exhaustive
//                                inventory lives in DRAFTS.md.
//   (n) typed edges           - a draft's edge sets are malformed or drift from the draft itself.
//                                `normative_references` (extracted: the front matter's normative
//                                in-family refs) and `references` (extracted: normative plus
//                                informative) are drift-checked bidirectionally against the draft's
//                                front matter and carry no adoption semantics. `adoption_requires`
//                                (authored: unconditional deployment dependencies; the only edges
//                                that close transitively for adoption) must be a subset of
//                                `normative_references`. `requires_when` (authored: conditional
//                                deployment edges) entries must be {when, requires} objects whose
//                                targets are cited in `references`.
//   (o) groups                - the manifest's `groups` enum is malformed, a draft's `group` is
//                                not in it, or the draft is not named under its group's "###"
//                                section in DRAFTS.md's catalog
//   (p) retired vocabulary    - "the core" / "OAuth core" / "Core's" as a name for the OAuth
//                                binding is retired family-wide (D122): every draft (except the
//                                OAuth binding's own document) and every reader surface must be
//                                free of it, modulo the adjectival followers and the explicit
//                                allowlist in RETIRED_CORE_ALLOWLIST
//   (u) binding packages      - README.md's "Find your path" generated "Minimum package" table
//                                (#709: verbs are the README's public front door, one link to
//                                the full catalog) is stale against the manifest, or
//                                BINDING_SLUGS (scripts/generate-drafts-index.mjs, itself
//                                derived from check-substrate-statements.mjs's Statement
//                                registry, the family's definition of "binding") names a slug
//                                that is not a family-manifest.json draft
//   (v) catalog stacks        - DRAFTS.md's generated "Reference stacks" table (#709 review,
//                                P2: the linked catalog must itself expose the manifest's
//                                reference-stacks/assurance-level axis, not just the
//                                per-document index) is stale against the manifest's
//                                `reference_stacks` object
//   (w) role axis             - a draft's `role` is not one of core/adapter-binding/companion/guide,
//                                does not match its derivation (#707 ruling: core is the substrate
//                                kernel alone, adapter-binding is exactly the Mission Substrate
//                                Statement/Assessment registry, guide is exactly every category:info
//                                document, companion is everything else), or `role` and
//                                `spec_maturity` disagree on the guide <-> not_applicable pairing
//   (x) spec-maturity axis    - a draft's `spec_maturity` is not one of
//                                candidate/experimental/sketch/not_applicable
//   (y) candidate honesty     - a draft whose `spec_maturity` is "candidate" contains prose in its
//                                own Introduction admitting its own interface is not yet
//                                stable (the #707 ruling's contradiction class: a manifest claiming
//                                more than the draft's own text does); a contradiction tripwire on
//                                top of (z), not the gate itself
//   (z) candidate gate        - the #723 review response: a draft whose `spec_maturity` is
//                                "candidate" must resolve, against candidate-gate.json and
//                                conformance-manifest.json, all of a complete requirement inventory
//                                (mechanical: a source.specs entry exists; attested: a recorded,
//                                commit-verified audit reference), every scoped `decide` issue
//                                recorded resolved_in_tree with a verifiable commit, a named
//                                Conformance-titled floor, and examples/vectors or a recorded,
//                                non-empty waiver reason (see
//                                scripts/generate-drafts-index.mjs's validateCandidateGate())
//   (aa) title drift          - a draft's front-matter `title:` != manifest `title`, or an
//                                in-family reference entry (I-D.<slug>, no revision suffix)
//                                in any draft's front matter has no `title:` or one that
//                                differs from the cited draft's manifest `title`
//   (ab) wire names          - CONTRIBUTING's Wire Names Convention: a name a draft declares in
//                                its IANA Considerations into a registry the family does not
//                                create does not contain `mission`, unless it is listed in
//                                GRANDFATHERED_WIRE_NAMES; or a grandfathered entry is no
//                                longer declared (remove it)
//   (ac) advertisement gate   - an authorization-server row a Mission metadata member needs
//                                under the reference's checked-in claims (reference-claims.json)
//                                is not tested, or those claims drift from the capabilities the
//                                reference verifies (see scripts/check-advertisement-gate.mjs, D1438)

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { validateExternalPins } from "./check-external-pins.mjs";
import { validateBundleManifests } from "./check-bundle-manifest.mjs";
import { validateAdvertisementGate } from "./check-advertisement-gate.mjs";
import {
  maturityDisplay,
  validateDraftsIndex,
  validateReferenceStacks,
  validateBindingPackages,
  validateFamilyCounts,
  validateNoStatusSections,
  validateCandidateGate,
  roleFor,
  CORE_SLUG,
  BINDING_SLUGS,
  GROUP_SECTION_TITLES,
  GO_LINK_PATTERN,
  START_MARKER,
  END_MARKER,
  REFERENCE_STACKS_START,
  REFERENCE_STACKS_END,
  FAMILY_COUNTS_START,
  FAMILY_COUNTS_END,
  BINDING_PACKAGES_START,
  BINDING_PACKAGES_END,
} from "./generate-drafts-index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const MANIFEST_PATH = path.join(ROOT, "family-manifest.json");
const README_PATH = path.join(ROOT, "README.md");
const DRAFTS_PATH = path.join(ROOT, "DRAFTS.md");
const ARCHITECTURE_PATH = path.join(ROOT, "draft-mcguinness-mission-architecture.md");

// The architecture document does not list itself in its own document map.
const ARCHITECTURE_SLUG = "draft-mcguinness-mission-architecture";

// The curated README must hand the reader off to both moved files.
const README_REQUIRED_LINKS = ["DRAFTS.md", "DEPENDENCIES.md"];

// A `summary` that is only one of these says nothing: the maturity words (and
// the words the old catalog used as one-word stubs) carry no description.
const BARE_SUMMARY_WORDS = new Set([
  "stable",
  "experimental",
  "sketch",
  "informational",
  "guide",
  "optional",
  "candidate",
  "core",
  "companion",
  "adapter-binding",
  "n/a",
  "not applicable",
  "not_applicable",
]);

// Check (m): a hand-typed document count outside a generated block. Exported
// so scripts/test-family-manifest.mjs can exercise it directly against
// string fixtures rather than only through a full-file mutation.
export const HAND_TYPED_COUNT = /\b\d+-document\b|\b\d+\s+documents?\b/i;

// Check (y): a candidate document's own Status section admitting its
// interface is not stable, scoped to a self-referential subject so a
// criterion-5 external-dependency disclosure does not trip it. Exported for
// the same reason as HAND_TYPED_COUNT above. This is a contradiction
// tripwire on top of check (z)'s structured candidate-gate, not the gate
// itself: a fixture test demonstrates its shape-sensitivity rather than
// hiding it (see the review's own P2 note).
export const UNSTABLE_SELF_CLAIM = /\bthis (?:document|profile|specification|binding|draft)\b[^.]{0,80}\bis\s+(?:not\s+(?:yet\s+)?a\s+stable\s+interface|unstable|not\s+yet\s+stable|immature)\b/i;

// Check (ab): CONTRIBUTING's Wire Names Convention. "New Mission-specific
// names introduced into shared registries outside the family include
// `mission`." The check reads declarations only (registration entries in
// IANA Considerations), never prose or JSON members, and classifies a
// registry as family-owned when any draft's IANA section creates or
// establishes it. Existing definitions are grandfathered explicitly; a
// grandfathered entry that is no longer declared is itself a finding, so
// the list shrinks as names are migrated.
// Keyed `slug|registry|name`, so an exemption covers one existing
// registration and never the same name newly registered elsewhere.
export const GRANDFATHERED_WIRE_NAMES = new Set([
  // OAuth Parameters, ruled grandfathered in the wire-name audit (#911, F1):
  "draft-mcguinness-oauth-mission-child-delegation|OAuth Parameters|parent",
  "draft-mcguinness-oauth-mission-child-delegation|OAuth Parameters|child_actor",
  "draft-mcguinness-oauth-mission-expansion|OAuth Parameters|predecessor",
  "draft-mcguinness-oauth-mission-expansion|OAuth Parameters|creation_request_id",
  "draft-mcguinness-oauth-mission-template|OAuth Parameters|dispatch_event_id",
  // OAuth Extensions Error, ruled in #963 (D4): reuse of the existing OAuth
  // error name of RFC 6749 Section 4.1.2.1, registered only to add its
  // token-endpoint usage location. The name keeps its upstream spelling
  // (CONTRIBUTING, Wire Names Convention); this is not a new wire name.
  "draft-mcguinness-oauth-mission|OAuth Extensions Error|temporarily_unavailable",
]);

// `mission` as a distinct name component: bounded by a non-alphanumeric
// separator or the name's ends, so `mission_widget`,
// `invalid_mission_widget`, `mission-dispatch`, `Mission-Reference`, and
// `.../mission/...` carry it and `permission` does not.
export const MISSION_COMPONENT = /(?:^|[^a-z0-9])mission(?:[^a-z0-9]|$)/i;

const WIRE_REGISTRY_QUOTE = /"([^"]+)"\s*(?:sub-)?[Rr]egistry/g;
const WIRE_REGISTRY_CREATE = /(?:create|establish)\w*\s+(?:a\s+|the\s+|an\s+)?(?:new\s+)?"([^"]+)"\s*(?:sub-)?[Rr]egistry/gi;
const WIRE_DECLARATIONS = [
  /^\s*[-*]\s+(?:(?:Claim|Metadata|Parameter|Field|Member|Header Parameter|Capability)\s+)?[Nn]ame\s*:\s*`?([^`\s]+)`?/,
  /^\s*[-*]\s+(?:Value|Error|Event Type|Token Type URI|URN|URI|Capability URN|Subtype name)\s*:\s*`?([^`\s]+)`?/,
  /^\s*[-*]\s+`([^`]+)`\s*(?:\([^)]*\))?\s*(?::.*)?$/,
];

// The lines of a draft's top-level IANA Considerations section, with
// fenced artwork marked so declarations are never read from examples.
function ianaLines(text) {
  const out = [];
  let inIana = false;
  let fence = false;
  text.split("\n").forEach((l, i) => {
    if (/^(~~~|```)/.test(l)) fence = !fence;
    if (!fence && /^# /.test(l)) inIana = /IANA/.test(l);
    if (!fence && /^--- back/.test(l)) inIana = false;
    if (inIana) out.push({ line: i + 1, text: l, fence });
  });
  return out;
}

// drafts: [{ slug, text }]. Returns finding strings.
export function validateWireNames(drafts, grandfathered = GRANDFATHERED_WIRE_NAMES) {
  const familyRegistries = new Set();
  for (const d of drafts) {
    // Only real IANA prose creates a registry; creation text inside a
    // fenced example must not exempt later declarations.
    const joined = ianaLines(d.text).filter((x) => !x.fence).map((x) => x.text).join(" ").replace(/\s+/g, " ");
    for (const m of joined.matchAll(WIRE_REGISTRY_CREATE)) familyRegistries.add(m[1].toLowerCase());
  }
  const declarations = [];
  for (const d of drafts) {
    let registry = null;
    let registryLevel = null;
    let para = [];
    const flush = () => {
      const t = para.map((x) => x.text).join(" ").replace(/\s+/g, " ");
      const quoted = [...t.matchAll(WIRE_REGISTRY_QUOTE)];
      if (quoted.length) registry = quoted[quoted.length - 1][1];
      // A URN in prose is a declaration only where the sentence registers
      // it ("This document registers `urn:...` in the ... registry"); a URN
      // merely mentioned (an inherited type, the namespace) is not.
      for (const m of t.matchAll(/\bregisters\s+`(urn:[^`\s]+)`/g)) declarations.push({ slug: d.slug, line: para[0].line, registry, name: m[1] });
      para = [];
    };
    const lines = ianaLines(d.text);
    for (let i = 0; i < lines.length; i++) {
      const { line, text, fence } = lines[i];
      if (fence) continue;
      const heading = text.match(/^(#{2,})\s+(.*?)\s*(?:\{#.*\})?$/);
      if (heading) {
        flush();
        const level = heading[1].length;
        const title = heading[2];
        // A registry heading sets the context; a sibling or shallower
        // heading replaces it; an entry heading nested under a registry
        // heading keeps the enclosing registry.
        if (/\bRegist(?:ry|ration|rations)\b/i.test(title)) {
          registry = title.replace(/\s+(?:Registration|Registrations|Registry)$/i, "");
          registryLevel = level;
        } else if (registryLevel === null || level <= registryLevel) {
          registry = title;
          registryLevel = level;
        }
        continue;
      }
      // Definition-list form: "URN:" / ": `urn:...`".
      if (/^(?:URN|URI|Name|Value):\s*$/.test(text) && i + 1 < lines.length) {
        const dd = lines[i + 1].text.match(/^:\s+`?([^`\s]+)`?/);
        if (dd) {
          flush();
          declarations.push({ slug: d.slug, line: lines[i + 1].line, registry, name: dd[1] });
          i++;
          continue;
        }
      }
      let name = null;
      for (const re of WIRE_DECLARATIONS) {
        const m = text.match(re);
        if (m) {
          name = m[1];
          break;
        }
      }
      if (name) {
        flush();
        declarations.push({ slug: d.slug, line, registry, name });
        continue;
      }
      if (/^\s*$/.test(text)) {
        flush();
        continue;
      }
      if (/^\s*[-*]\s/.test(text) || /^\s+\S/.test(text)) continue;
      para.push({ line, text });
    }
    flush();
  }
  const findings = [];
  const keyOf = (x) => `${x.slug}|${x.registry ?? ""}|${x.name}`;
  const declaredKeys = new Set(declarations.map(keyOf));
  for (const x of declarations) {
    if (x.registry && familyRegistries.has(x.registry.toLowerCase())) continue;
    if (MISSION_COMPONENT.test(x.name)) continue;
    if (grandfathered.has(keyOf(x))) continue;
    findings.push(`${x.slug}.md:${x.line}: \`${x.name}\` is declared in ${x.registry ? `the "${x.registry}" registry` : "a registry"} outside the family without a \`mission\` name component (CONTRIBUTING, Wire Names Convention); prefix it, or grandfather "${keyOf(x)}" in GRANDFATHERED_WIRE_NAMES with a ruling`);
  }
  for (const key of grandfathered) {
    if (!declaredKeys.has(key)) findings.push(`GRANDFATHERED_WIRE_NAMES lists "${key}", which no draft declares in that registry any more; remove the entry`);
  }
  return findings;
}

const errors = [];
const fail = (check, msg) => errors.push(`[${check}] ${msg}`);

function readFile(p, label) {
  try {
    return fs.readFileSync(p, "utf8");
  } catch (e) {
    console.error(`Cannot read ${label} at ${p}: ${e.message}`);
    process.exit(1);
  }
}

function loadManifest() {
  const text = readFile(MANIFEST_PATH, "family-manifest.json");
  try {
    return JSON.parse(text);
  } catch (e) {
    console.error(`family-manifest.json is not valid JSON: ${e.message}`);
    process.exit(1);
  }
}

function parseFrontMatterCategory(text) {
  const m = text.match(/^---\n([\s\S]*?)\n---/);
  if (!m) return null;
  const km = m[1].match(/^category:\s*(.*)$/m);
  return km ? km[1].trim() : null;
}

function unquoteYaml(v) {
  return v.length >= 2 && v[0] === v[v.length - 1] && (v[0] === '"' || v[0] === "'") ? v.slice(1, -1) : v;
}

// The front matter's own `title:` value, one layer of matching YAML quotes
// removed; null when the front matter has no title line.
export function parseFrontMatterTitle(text) {
  const m = text.match(/^---\n([\s\S]*?)\n---/);
  if (!m) return null;
  const km = m[1].match(/^title:\s*(.*?)\s*$/m);
  return km ? unquoteYaml(km[1]) : null;
}

// Every in-family reference entry in a draft's front matter, with the title
// it renders (null when the entry has none). A key pinned to a numbered
// revision (I-D.draft-mcguinness-x-03) is not a manifest slug, so a
// deliberate citation of a historical version keeps that version's title.
export function parseFamilyRefTitles(text, familySlugs) {
  const fmEnd = text.indexOf("\n--- abstract");
  const head = fmEnd > 0 ? text.slice(0, fmEnd) : text.slice(0, 8000);
  const out = [];
  const re = /^  I-D\.(draft-mcguinness-[a-z0-9-]+):[ \t]*\r?\n((?:    .*\r?\n|[ \t]*\r?\n)*)/gm;
  let m;
  while ((m = re.exec(head))) {
    if (!familySlugs.has(m[1])) continue;
    const tm = m[2].match(/^    title:\s*(.*?)\s*$/m);
    out.push({ slug: m[1], title: tm ? unquoteYaml(tm[1]) : null });
  }
  return out;
}

// The in-family references a draft's own front matter declares, split by
// reference class: the ground truth the manifest's extracted edge sets must
// match. Only slugs that are family drafts count; external I-Ds are out of
// scope here.
function parseFamilyRefs(text, familySlugs) {
  const fmEnd = text.indexOf("\n--- abstract");
  const head = fmEnd > 0 ? text.slice(0, fmEnd) : text.slice(0, 8000);
  const collect = (block) => {
    const out = new Set();
    if (!block) return out;
    const re = /^  I-D\.(draft-mcguinness-[a-z0-9-]+):/gm;
    let m;
    while ((m = re.exec(block[1]))) {
      if (familySlugs.has(m[1])) out.add(m[1]);
    }
    return out;
  };
  return {
    normative: collect(head.match(/^normative:[ \t]*\r?\n([\s\S]*?)^(?:informative:|--- )/m)),
    informative: collect(head.match(/^informative:[ \t]*\r?\n([\s\S]*?)(?:^--- |$(?![\s\S]))/m)),
  };
}

// Returns the body text of a markdown section: from just after a heading line
// matched by `matchFn(headingText, level)` up to (but not including) the next
// heading of the same or shallower level. Anchor suffixes like " {#id}" are
// stripped from heading text before matching. Returns null if not found.
function extractSection(markdown, matchFn) {
  const lines = markdown.split("\n");
  const headings = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(#{1,6})\s+(.*)$/);
    if (!m) continue;
    const level = m[1].length;
    const text = m[2].replace(/\s*\{#[^}]*\}\s*$/, "").trim();
    headings.push({ level, text, line: i });
  }
  const startIdx = headings.findIndex((h) => matchFn(h.text, h.level));
  if (startIdx === -1) return null;
  const start = headings[startIdx];
  let endLine = lines.length;
  for (let j = startIdx + 1; j < headings.length; j++) {
    if (headings[j].level <= start.level) {
      endLine = headings[j].line;
      break;
    }
  }
  return lines.slice(start.line + 1, endLine).join("\n");
}

// (t) Mapping Assessment pins (#643 review; re-pointed by #708 when the
// assessment moved from the substrate to the OAuth binding, and by #1794
// (D973) when it moved to the architecture document). The architecture's
// informative Mapping Assessment of the OAuth binding carries two pins:
//
//   - `assessed-substrate-digest`: the first 16 hex of sha256 of the
//     substrate file it was last re-read against, hashed here from the
//     live file, so the marker must move in the same change that moves
//     the substrate. A coupling device, not proof the re-read happened.
//   - `assessed-binding-snapshot`: the full commit and the 64-hex content
//     sha256 of the assessed OAuth binding snapshot. It is the single
//     source of truth for that pin and is validated against the pinned
//     source (`git show <commit>:<binding>`), never the current binding
//     file, so a later binding edit leaves the Assessment pinned to the
//     revision it assessed (later revisions are unassessed).
//
// Everything else that names the snapshot must agree with that marker:
// the appendix prose states the same commit and digest; the architecture
// carries the snapshot reference (ASSESSMENT_SNAPSHOT_REF), whose target
// is the binding file at exactly that commit (never the moving editor's
// copy, a branch, or a URL without the full commit) and which names no
// other commit; every citation inside the appendix uses that reference,
// never the ordinary `{{I-D.draft-mcguinness-oauth-mission}}`, whose
// target is the latest Editor's Draft (#1860 review); and every
// `Section "<title>"` it cites names a heading that exists at the commit.
//
// A failure is an editorial finding, never a conformance one.
export const ASSESSMENT_FILE = "draft-mcguinness-mission-architecture.md";
export const ASSESSMENT_TITLE = "OAuth Binding Mapping Assessment";
export const ASSESSED_BINDING_FILE = "draft-mcguinness-oauth-mission.md";
export const ASSESSED_SUBSTRATE_FILE = "draft-mcguinness-mission-substrate.md";
export const ASSESSMENT_SNAPSHOT_REF = "OAUTH-BINDING-SNAPSHOT";
export const ASSESSED_BINDING_REF = "I-D.draft-mcguinness-oauth-mission";
const SNAPSHOT_REPO = "https://github.com/mcguinness/mission-bound-authorization";

// Heading titles of a kramdown draft, anchors stripped, fenced blocks skipped.
export function headingTitles(markdown) {
  const titles = new Set();
  let fence = null;
  for (const line of markdown.split("\n")) {
    const f = line.match(/^(~~~|```)/);
    if (f) {
      if (fence === null) fence = f[1];
      else if (fence === f[1]) fence = null;
      continue;
    }
    if (fence !== null) continue;
    const m = line.match(/^#{1,6}\s+(.*)$/);
    if (m) titles.add(m[1].replace(/\s*\{#[^}]*\}\s*$/, "").trim());
  }
  return titles;
}

// Every title a `{{<key>}}, Section(s) "..."` citation names, read with
// line wraps joined. `key` defaults to the snapshot reference.
export function citedBindingTitles(text, key = ASSESSMENT_SNAPSHOT_REF) {
  const flat = text.replace(/\s+/g, " ");
  const esc = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`\\{\\{${esc}\\}\\},? Sections? ((?:"[^"]+"(?:,? (?:and )?)?)+)`, "g");
  const out = [];
  let m;
  while ((m = re.exec(flat))) {
    for (const q of m[1].matchAll(/"([^"]+)"/g)) out.push(q[1]);
  }
  return out;
}

// The raw YAML lines of one front-matter reference entry (`  <key>:` and
// its deeper-indented lines), or null when the front matter has none.
export function frontMatterReference(markdown, key) {
  const lines = markdown.split("\n");
  if (lines[0] !== "---") return null;
  const close = lines.findIndex((l, i) => i > 0 && /^--- (abstract|middle)\b/.test(l));
  const end = close === -1 ? lines.length : close;
  const start = lines.findIndex((l, i) => i < end && l === `  ${key}:`);
  if (start === -1) return null;
  const entry = [lines[start]];
  for (let i = start + 1; i < end && /^ {4,}\S/.test(lines[i]); i++) entry.push(lines[i]);
  return entry.join("\n");
}

// Findings for the snapshot reference's target against the pinned commit.
export function snapshotTargetFindings(target, commit) {
  const where = `${ASSESSMENT_FILE}: ${ASSESSMENT_SNAPSHOT_REF}`;
  if (!target) return [`${where} has no target`];
  const findings = [];
  if (/mcguinness\.github\.io/.test(target)) {
    findings.push(`${where} target ${target} is the moving editor's copy, not the pinned snapshot`);
  }
  if (!/[0-9a-f]{40}/.test(target)) {
    findings.push(`${where} target ${target} carries no full 40-hex commit (a branch name or latest copy is not the pinned snapshot)`);
  } else if (!target.includes(commit)) {
    findings.push(`${where} target ${target} does not name the pinned commit ${commit.slice(0, 12)}`);
  }
  const canonical = `${SNAPSHOT_REPO}/blob/${commit}/${ASSESSED_BINDING_FILE}`;
  if (findings.length === 0 && target !== canonical) {
    findings.push(`${where} target ${target} is not the binding file at the pinned commit (${canonical})`);
  }
  return findings;
}

// `assessmentText` is the architecture draft, `substrateBytes` the live
// substrate file, and `showAtCommit(commit, file)` returns that file's
// bytes at that commit, or null when git cannot resolve it.
export function validateAssessmentPin({ assessmentText, substrateBytes, showAtCommit }) {
  const findings = [];
  const section = extractSection(assessmentText, (t, l) => l === 1 && t === ASSESSMENT_TITLE);
  if (section === null) {
    return [`${ASSESSMENT_FILE}: no "${ASSESSMENT_TITLE}" appendix`];
  }
  const sm = section.match(/<!-- assessed-substrate-digest: ([0-9a-f]{16}) -->/);
  const srcDigest = createHash("sha256").update(substrateBytes).digest("hex");
  if (!sm) {
    findings.push(`${ASSESSMENT_FILE}: assessed-substrate-digest marker missing from the Mapping Assessment appendix`);
  } else if (sm[1] !== srcDigest.slice(0, 16)) {
    findings.push(
      `assessed-substrate-digest ${sm[1]} != sha256(${ASSESSED_SUBSTRATE_FILE}) ${srcDigest.slice(0, 16)}; the substrate changed: re-read the Mapping Assessment, then re-pin the marker`,
    );
  }
  const bm = section.match(/<!-- assessed-binding-snapshot: ([0-9a-f]{40}) ([0-9a-f]{64}) -->/);
  if (!bm) {
    findings.push(`${ASSESSMENT_FILE}: assessed-binding-snapshot marker (full commit and 64-hex content sha256) missing from the Mapping Assessment appendix`);
    return findings;
  }
  const [, commit, digest] = bm;
  const prose = section.replace(/<!--[\s\S]*?-->/g, "");
  if (!prose.includes(commit) || !prose.includes(digest)) {
    findings.push(`${ASSESSMENT_FILE}: the Mapping Assessment's text must state the pinned snapshot commit ${commit.slice(0, 12)} and content digest ${digest.slice(0, 12)} that its assessed-binding-snapshot marker records`);
  }

  // The snapshot reference: present, pinned to exactly this commit.
  const entry = frontMatterReference(assessmentText, ASSESSMENT_SNAPSHOT_REF);
  if (entry === null) {
    findings.push(`${ASSESSMENT_FILE}: the front matter has no ${ASSESSMENT_SNAPSHOT_REF} reference for the assessed snapshot`);
  } else {
    const tm = entry.match(/^ {4}target:\s*(\S+)\s*$/m);
    findings.push(...snapshotTargetFindings(tm ? tm[1] : null, commit));
    for (const other of new Set(entry.match(/[0-9a-f]{40}/g) ?? [])) {
      if (other !== commit) {
        findings.push(`${ASSESSMENT_FILE}: ${ASSESSMENT_SNAPSHOT_REF} names commit ${other.slice(0, 12)}, not the pinned ${commit.slice(0, 12)}`);
      }
    }
  }

  // Citations inside the appendix: the snapshot reference only.
  if (prose.includes(`{{${ASSESSED_BINDING_REF}}}`)) {
    findings.push(`${ASSESSMENT_FILE}: the Mapping Assessment cites {{${ASSESSED_BINDING_REF}}}, the moving Editor's Draft; cite {{${ASSESSMENT_SNAPSHOT_REF}}} instead`);
  }
  const cited = citedBindingTitles(section);
  if (cited.length === 0) {
    findings.push(`${ASSESSMENT_FILE}: the Mapping Assessment cites no section of the assessed snapshot ({{${ASSESSMENT_SNAPSHOT_REF}}}, Section "...")`);
  }

  const bytes = showAtCommit(commit, ASSESSED_BINDING_FILE);
  if (bytes === null) {
    findings.push(`assessed-binding-snapshot: ${ASSESSED_BINDING_FILE} is not resolvable at ${commit.slice(0, 12)} in local git history (a shallow clone? fetch full history)`);
    return findings;
  }
  const actual = createHash("sha256").update(bytes).digest("hex");
  if (actual !== digest) {
    findings.push(`assessed-binding-snapshot: sha256(${ASSESSED_BINDING_FILE} at ${commit.slice(0, 12)}) ${actual.slice(0, 16)} != pinned ${digest.slice(0, 16)}`);
    return findings;
  }
  const titles = headingTitles(bytes.toString("utf8"));
  for (const title of cited) {
    if (!titles.has(title)) {
      findings.push(`${ASSESSMENT_FILE}: the Mapping Assessment cites Section "${title}" of the OAuth binding, which has no such section at the pinned snapshot ${commit.slice(0, 12)}`);
    }
  }
  return findings;
}

// Identifier-boundary containment check: true if `token` occurs in `text`
// without being a substring of a larger hyphenated/alnum identifier on
// either side (so "approval" doesn't match inside "approval-revision", and
// a short slug doesn't match inside a longer slug that extends it).
function containsToken(text, token) {
  const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`);
  return re.test(text);
}

function shortForm(slug) {
  return slug.replace(/^draft-mcguinness-/, "");
}

// Collects every backtick-quoted token (`` `token` ``, bare or inside a
// `[`token`](url)` link) out of a text blob. Backticks are exact delimiters,
// so this cannot mistake a short slug for a substring of a longer one the way
// plain containment matching could.
function extractBacktickedTokens(text) {
  const set = new Set();
  const re = /`([a-z0-9-]+)`/g;
  let m;
  while ((m = re.exec(text))) set.add(m[1]);
  return set;
}

// Validates a declared string enum on the manifest: non-empty, string-valued,
// duplicate-free. Findings are reported under `check`.
function validateEnumArray(check, name, arr) {
  if (!Array.isArray(arr) || arr.length === 0) {
    fail(check, `family-manifest.json's top-level "${name}" must be a non-empty array`);
    return false;
  }
  let ok = true;
  const seen = new Set();
  for (const v of arr) {
    if (typeof v !== "string" || v.length === 0) {
      fail(check, `family-manifest.json's "${name}" contains a non-string or empty entry: ${JSON.stringify(v)}`);
      ok = false;
      continue;
    }
    if (seen.has(v)) {
      fail(check, `family-manifest.json's "${name}" has a duplicate entry: "${v}"`);
      ok = false;
    }
    seen.add(v);
  }
  return ok;
}

function main() {
  const manifest = loadManifest();
  const drafts = manifest.drafts;
  if (!Array.isArray(drafts)) {
    console.error("family-manifest.json: `drafts` must be an array");
    process.exit(1);
  }

  // Structural gate: every entry needs a string slug and file before any
  // other check can reason about it; a malformed entry would otherwise
  // crash later checks mid-run instead of producing one clean finding.
  const malformed = drafts.filter((d) => typeof d?.slug !== "string" || d.slug.length === 0 || typeof d?.file !== "string" || d.file.length === 0);
  if (malformed.length > 0) {
    console.error(`family-manifest check FAILED: ${malformed.length} drafts[] entr${malformed.length === 1 ? "y" : "ies"} missing a string slug/file:`);
    for (const d of malformed) console.error(`  - ${JSON.stringify({ slug: d?.slug, file: d?.file })}`);
    process.exit(1);
  }

  const onDisk = fs
    .readdirSync(ROOT)
    .filter((f) => /^draft-.*\.md$/.test(f))
    .sort();
  const onDiskSet = new Set(onDisk);
  const manifestFiles = new Set(drafts.map((d) => d.file));
  const manifestSlugs = new Set(drafts.map((d) => d.slug));

  // `slug` is the foreign key for requires/references/reference_stacks and
  // the go-link check; a duplicate would make every edge to it ambiguous
  // while the Sets above silently collapse it.
  for (const [field, set] of [["slug", manifestSlugs], ["file", manifestFiles]]) {
    if (set.size !== drafts.length) {
      const seen = new Set();
      for (const d of drafts) {
        if (seen.has(d[field])) fail("inventory", `drafts[] lists ${field} "${d[field]}" more than once`);
        seen.add(d[field]);
      }
    }
  }

  // (a) Inventory drift
  if (typeof manifest.count === "number" && manifest.count !== drafts.length) {
    fail("inventory", `family-manifest.json declares count ${manifest.count} but drafts[] has ${drafts.length} entries`);
  }
  for (const f of onDisk) {
    if (!manifestFiles.has(f)) fail("inventory", `${f} exists on disk but has no family-manifest.json entry`);
  }
  for (const d of drafts) {
    if (!onDiskSet.has(d.file)) fail("inventory", `family-manifest.json lists ${d.file}, which does not exist on disk`);
  }
  // Publication is zero-or-more metadata, never a one-document invariant:
  // any draft MAY carry datatracker_url once it publishes, and each such URL
  // must name the draft's own slug.
  for (const d of drafts) {
    if (d.datatracker_url === undefined) continue;
    if (
      typeof d.datatracker_url !== "string" ||
      !d.datatracker_url.startsWith("https://datatracker.ietf.org/doc/") ||
      !d.datatracker_url.includes(d.slug)
    ) {
      fail("inventory", `${d.slug}: datatracker_url must be a datatracker URL naming the draft's own slug, got ${JSON.stringify(d.datatracker_url)}`);
    }
  }

  // (b) Category mismatch (only checked for drafts that exist on disk)
  for (const d of drafts) {
    if (!onDiskSet.has(d.file)) continue;
    const text = readFile(path.join(ROOT, d.file), d.file);
    const actual = parseFrontMatterCategory(text);
    if (actual !== d.category) {
      fail("category", `${d.file}: front-matter category is "${actual}", manifest says "${d.category}"`);
    }
  }

  // (aa) Title drift: the manifest's `title` is the one name the family uses
  // for a draft. The draft's own front matter and every in-family reference
  // entry citing it must carry that exact title, or a References section
  // renders a name the family has retired.
  const titleBySlug = new Map(drafts.map((d) => [d.slug, d.title]));
  for (const d of drafts) {
    if (!onDiskSet.has(d.file)) continue;
    const text = readFile(path.join(ROOT, d.file), d.file);
    const actual = parseFrontMatterTitle(text);
    if (actual !== d.title) {
      fail("title", `${d.file}: front-matter title is ${JSON.stringify(actual)}, manifest says ${JSON.stringify(d.title)}`);
    }
    for (const ref of parseFamilyRefTitles(text, manifestSlugs)) {
      const want = titleBySlug.get(ref.slug);
      if (ref.title !== want) {
        fail("title", `${d.file}: reference I-D.${ref.slug} has title ${JSON.stringify(ref.title)}, manifest says ${JSON.stringify(want)}`);
      }
    }
  }

  // (c) Catalog coverage: every draft must be named under DRAFTS.md's "The
  // documents" prose section. DRAFTS.md, not README.md, is the exhaustive
  // catalog; the generated index above that section is validated for
  // freshness by (l) instead of for coverage here.
  const draftsDoc = readFile(DRAFTS_PATH, "DRAFTS.md");
  const catalogSection = extractSection(draftsDoc, (t, l) => l === 2 && t === "The documents");
  if (catalogSection === null) {
    fail("drafts-catalog", `could not find a "## The documents" section in DRAFTS.md`);
  } else {
    for (const d of drafts) {
      if (!containsToken(catalogSection, d.slug)) {
        fail("drafts-catalog", `${d.slug} is not named under DRAFTS.md's "The documents" section`);
      }
    }
  }

  // (d) Architecture document-map coverage AND group agreement: every draft
  // (other than the architecture document itself) must be named by its short
  // form INSIDE the doc-map group that corresponds to its manifest `group`,
  // so the two maps cannot drift (review of PR #630).
  const DOCMAP_GROUP_HEADERS = {
    "architecture": "Architecture mappings",
    "bindings-substrate": "The substrate and the bindings",
    "approval-time": "Approval time",
    "lifecycle": "Lifecycle",
    "cross-domain-projection": "Cross-domain projection and continuity",
    "runtime-enforcement": "Runtime enforcement",
    "agent-runtime": "Agent runtime",
    "sub-agents": "Sub-agents",
    "proof-portability": "Proof and portability",
    "security-model": "Security model",
  };
  const architecture = readFile(ARCHITECTURE_PATH, "draft-mcguinness-mission-architecture.md");
  const docMapSection = extractSection(architecture, (t, l) => l === 1 && t === "Mission Document Map");
  if (docMapSection === null) {
    fail("architecture-map", `could not find a "# Mission Document Map" section in draft-mcguinness-mission-architecture.md`);
  } else {
    // Split the map into segments by its bold group headers.
    const segRe = /^\*\*(.+):\*\*$/gm;
    const headers = [];
    let sm;
    while ((sm = segRe.exec(docMapSection))) headers.push({ name: sm[1], at: sm.index });
    const segments = {};
    for (let i = 0; i < headers.length; i++) {
      const end = i + 1 < headers.length ? headers[i + 1].at : docMapSection.length;
      segments[headers[i].name] = docMapSection.slice(headers[i].at, end);
    }
    for (const d of drafts) {
      if (d.slug === ARCHITECTURE_SLUG) continue;
      const header = DOCMAP_GROUP_HEADERS[d.group];
      if (header === undefined) {
        fail("architecture-map", `group "${d.group}" has no doc-map header mapping in this checker; add it to DOCMAP_GROUP_HEADERS`);
        continue;
      }
      const seg = segments[header];
      if (seg === undefined) {
        fail("architecture-map", `the Mission Document Map has no "**${header}:**" group for manifest group "${d.group}"`);
        continue;
      }
      if (!containsToken(seg, shortForm(d.slug))) {
        const where = Object.entries(segments).find(([, s]) => containsToken(s, shortForm(d.slug)));
        fail(
          "architecture-map",
          `${d.slug} (short form "${shortForm(d.slug)}") is not under the doc-map group "**${header}:**" its manifest group "${d.group}" places it${where ? ` (found under "**${where[0]}:**" instead)` : " (not named in the map at all)"}`
        );
      }
    }
  }

  // (e) Verbs: the manifest declares the verb spine once, and every draft
  // claims at least one of those verbs.
  validateEnumArray("verbs", "verbs", manifest.verbs);
  const validVerbs = new Set(Array.isArray(manifest.verbs) ? manifest.verbs : []);
  for (const d of drafts) {
    if (!Array.isArray(d.verbs) || d.verbs.length === 0) {
      fail("verbs", `${d.slug}: "verbs" must be a non-empty array, got ${JSON.stringify(d.verbs)}`);
      continue;
    }
    const seen = new Set();
    for (const v of d.verbs) {
      if (!validVerbs.has(v)) {
        fail("verbs", `${d.slug}: verb ${JSON.stringify(v)} is not one of ${JSON.stringify([...validVerbs])}`);
      }
      if (seen.has(v)) fail("verbs", `${d.slug}: verb "${v}" is listed more than once`);
      seen.add(v);
    }
  }

  // (f) Draft copy: the one-sentence summary DRAFTS.md's index renders, and
  // the adoption trigger a reader chooses by. A summary that is only a
  // maturity word describes nothing.
  for (const d of drafts) {
    for (const field of ["title", "summary", "pull_when"]) {
      const v = d[field];
      if (typeof v !== "string" || v.trim().length === 0) {
        fail("draft-copy", `${d.slug}: "${field}" must be a non-empty string, got ${JSON.stringify(v)}`);
      }
    }
    if (typeof d.summary === "string") {
      const bare = d.summary.trim().toLowerCase().replace(/\.$/, "");
      if (BARE_SUMMARY_WORDS.has(bare)) {
        fail("draft-copy", `${d.slug}: "summary" is the bare word "${d.summary.trim()}", which describes nothing`);
      }
    }
  }

  // (g) Reference stacks: a transcription of the Architecture's four
  // cumulative stacks ({#reference-architecture}), never a taxonomy of the
  // manifest's own. Structure is validated here; fidelity to the
  // Architecture's prose is an editorial obligation recorded in the object's
  // $comment.
  const stacks = manifest.reference_stacks;
  if (typeof stacks !== "object" || stacks === null || Array.isArray(stacks)) {
    fail("reference-stacks", `family-manifest.json's top-level "reference_stacks" must be an object`);
  } else {
    const stackNames = Object.keys(stacks).filter((k) => !k.startsWith("$"));
    const EXPECTED_STACKS = [
      "protocol-core",
      "reference-security-architecture",
      "recommended-agent-architecture",
      "high-assurance-architecture",
    ];
    for (const name of EXPECTED_STACKS) {
      if (!stackNames.includes(name)) {
        fail("reference-stacks", `reference_stacks is missing the Architecture's "${name}" stack`);
      }
    }
    for (const name of stackNames) {
      if (!EXPECTED_STACKS.includes(name)) {
        fail("reference-stacks", `reference_stacks names "${name}", which is not one of the Architecture's four stacks`);
      }
    }
    const checkSlugList = (name, field, arr, { allowEmpty, allowCore } = {}) => {
      if (arr === undefined) return;
      if (!Array.isArray(arr) || (!allowEmpty && arr.length === 0)) {
        fail("reference-stacks", `stack "${name}": "${field}" must be a non-empty array of manifest slugs`);
        return;
      }
      const seen = new Set();
      for (const slug of arr) {
        const isCoreFacility = allowCore && typeof slug === "string" && /^core:[a-z][a-z0-9-]*$/.test(slug);
        if (!isCoreFacility && !manifestSlugs.has(slug)) {
          fail("reference-stacks", `stack "${name}": "${field}" entry ${JSON.stringify(slug)} is not a manifest draft slug${allowCore ? ' or a "core:" binding facility' : ""}`);
        }
        if (seen.has(slug)) fail("reference-stacks", `stack "${name}": "${field}" lists "${slug}" more than once`);
        seen.add(slug);
      }
    };
    for (const name of stackNames) {
      const s = stacks[name];
      if (typeof s !== "object" || s === null || Array.isArray(s)) {
        fail("reference-stacks", `stack "${name}" must be an object, got ${JSON.stringify(s)}`);
        continue;
      }
      for (const field of ["level", "summary"]) {
        if (typeof s[field] !== "string" || s[field].trim().length === 0) {
          fail("reference-stacks", `stack "${name}": "${field}" must be a non-empty string`);
        }
      }
      if (s.contains !== null && !stackNames.includes(s.contains)) {
        fail("reference-stacks", `stack "${name}": "contains" must be null or another stack name, got ${JSON.stringify(s.contains)}`);
      }
      if (s.contains === name) {
        fail("reference-stacks", `stack "${name}": "contains" refers to itself`);
      }
      if (s.contains === null && !manifestSlugs.has(s.binding)) {
        fail("reference-stacks", `stack "${name}" is the root stack and must pin "binding" to a manifest slug (the stacks are the Architecture's OAuth realization), got ${JSON.stringify(s.binding)}`);
      }
      if (typeof s.architecture_name !== "string" || s.architecture_name.length === 0) {
        fail("reference-stacks", `stack "${name}": "architecture_name" (the Architecture's own name for this stack) is required`);
      } else if (!architecture.includes(s.architecture_name)) {
        fail("reference-stacks", `stack "${name}": architecture_name "${s.architecture_name}" no longer appears in draft-mcguinness-mission-architecture.md; the transcription must be re-checked against {#reference-architecture}`);
      }
      if (s.level === "Runtime-Enforced" && (!Array.isArray(s.freshness_one_of) || s.freshness_one_of.length === 0)) {
        fail("reference-stacks", `stack "${name}": the Runtime-Enforced level requires a non-empty "freshness_one_of" (the Architecture requires a freshness source, of which Status is only one realization)`);
      }
      checkSlugList(name, "adds", s.adds, { allowEmpty: true });
      checkSlugList(name, "freshness_one_of", s.freshness_one_of, { allowCore: true });
    }
    // The stacks are cumulative: exactly one root, and every `contains`
    // chain must reach it without a cycle.
    const roots = stackNames.filter((n) => stacks[n]?.contains === null);
    if (roots.length !== 1) {
      fail("reference-stacks", `expected exactly one root stack (contains: null), found ${roots.length} (${roots.join(", ") || "none"})`);
    }
    for (const name of stackNames) {
      const visited = new Set([name]);
      let cur = stacks[name]?.contains;
      while (typeof cur === "string" && stackNames.includes(cur)) {
        if (visited.has(cur)) {
          fail("reference-stacks", `stack "${name}": "contains" chain cycles at "${cur}"`);
          break;
        }
        visited.add(cur);
        cur = stacks[cur]?.contains;
      }
    }
  }

  // (h) maintenance enum: `maintenance` must be one of the manifest's own
  // declared `maintenance_classes`.
  validateEnumArray("maintenance-enum", "maintenance_classes", manifest.maintenance_classes);
  const validMaintenance = new Set(Array.isArray(manifest.maintenance_classes) ? manifest.maintenance_classes : []);
  for (const d of drafts) {
    if (!validMaintenance.has(d.maintenance)) {
      fail("maintenance-enum", `${d.slug}: maintenance "${d.maintenance}" is not one of ${JSON.stringify([...validMaintenance])}`);
    }
  }

  // (i) maintenance evidence: an "active-experimental" draft must name a
  // maintenance owner and carry a date-shaped review horizon.
  const DATE_SHAPED = /^\d{4}-\d{2}-\d{2}$/;
  for (const d of drafts) {
    if (d.maintenance !== "active-experimental") continue;
    if (typeof d.maintenance_owner !== "string" || d.maintenance_owner.length === 0) {
      fail("maintenance-evidence", `${d.slug}: maintenance "active-experimental" requires a non-empty "maintenance_owner"`);
    }
    if (typeof d.maintenance_review_after !== "string" || !DATE_SHAPED.test(d.maintenance_review_after)) {
      fail("maintenance-evidence", `${d.slug}: maintenance "active-experimental" requires a date-shaped (YYYY-MM-DD) "maintenance_review_after", got ${JSON.stringify(d.maintenance_review_after)}`);
    }
  }

  // (j) External pin registry: structural validation only (P2, review of
  // PR #595). Content verification against live source repos happens at
  // Ship 3, not here.
  for (const e of validateExternalPins(ROOT)) fail("external-pins", e);

  // (k) Bundle manifest(s): structural validation plus a cross-reference
  // against the external pin registry, chained the same way as (j). Rejects
  // the check if a bundle consumes a "pending" registry entry.
  for (const e of validateBundleManifests(ROOT)) fail("bundle-manifest", e);

  // (ac) Advertisement gate: the reference's checked-in claims, Token
  // Exchange's included, and every row they make applicable (D1438).
  for (const e of validateAdvertisementGate(ROOT).errors) fail("advertisement-gate", e);

  // (l) Generated index: DRAFTS.md's marker block must be what the manifest
  // renders today, and every spec_maturity value must have a display word
  // for that block's Spec maturity column.
  for (const e of validateDraftsIndex(ROOT)) fail("drafts-index", e);
  for (const e of validateFamilyCounts(ROOT)) fail("drafts-index", e);
  for (const d of drafts) {
    if (maturityDisplay(d.spec_maturity) === null) {
      fail("drafts-index", `${d.slug}: spec_maturity "${d.spec_maturity}" has no display word for DRAFTS.md's index`);
    }
  }

  // (m) Curated README: two hand-offs and one naming rule. README.md is
  // curated prose whose structure is deliberately not validated (with one
  // exception: the "Find your path" section's generated "Minimum package"
  // table, checked for freshness by (u) below); what must
  // hold here is that it points at the catalog and the dependency report,
  // and that any full draft name it quotes is a real family draft.
  const readme = readFile(README_PATH, "README.md");
  for (const target of README_REQUIRED_LINKS) {
    const escaped = target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (!new RegExp(`\\]\\([^)]*${escaped}\\)`).test(readme)) {
      fail("readme-curated", `README.md does not link ${target}`);
    }
  }
  for (const token of extractBacktickedTokens(readme)) {
    if (!token.startsWith("draft-")) continue;
    if (!manifestSlugs.has(token)) {
      fail("readme-curated", `README.md quotes \`${token}\`, which is not a family-manifest.json draft slug`);
    }
  }
  // Editor's-copy links are the reader's actual navigation: a mistyped slug
  // renders fine and 404s at click time, so every #go.<slug>.html target in
  // the curated files must be a manifest draft.
  for (const [label, text] of [["README.md", readme], ["DRAFTS.md", draftsDoc]]) {
    const goRe = new RegExp(GO_LINK_PATTERN, "g");
    let gm;
    while ((gm = goRe.exec(text))) {
      if (!manifestSlugs.has(gm[1])) {
        fail("readme-curated", `${label} links the editor's copy of "${gm[1]}", which is not a family-manifest.json draft slug`);
      }
    }
  }

  // Hand-typed document counts (#707 ruling item 3: "ALL counts in
  // README/DRAFTS derived/generated, never hand-written"). A numeral count
  // belongs in a generated block (family-counts, the index, binding-packages,
  // reference-stacks) or nowhere; this scans the curated prose OUTSIDE those
  // blocks for the shape that goes stale the moment a draft is added or
  // removed ("42-document suite", "6 documents"), so a future author cannot
  // silently retype a count that the manifest already knows.
  const GENERATED_BLOCK_MARKERS = [
    [START_MARKER, END_MARKER],
    [REFERENCE_STACKS_START, REFERENCE_STACKS_END],
    [FAMILY_COUNTS_START, FAMILY_COUNTS_END],
    [BINDING_PACKAGES_START, BINDING_PACKAGES_END],
  ];
  function stripGeneratedBlocks(text) {
    let out = text;
    for (const [start, end] of GENERATED_BLOCK_MARKERS) {
      const re = new RegExp(`${start.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[\\s\\S]*?${end.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`, "g");
      out = out.replace(re, "");
    }
    return out;
  }
  for (const [label, text] of [["README.md", readme], ["DRAFTS.md", draftsDoc]]) {
    const stripped = stripGeneratedBlocks(text);
    const m = stripped.match(HAND_TYPED_COUNT);
    if (m) {
      const ctx = stripped.slice(Math.max(0, m.index - 40), m.index + m[0].length + 20);
      fail("readme-curated", `${label}: hand-typed document count "${m[0]}" outside a generated block ("...${ctx}..."); derive it from the manifest instead`);
    }
  }

  // (n) Typed dependency edges: `requires` is the draft's normative in-family
  // reference set, extracted from and drift-checked against the draft's own
  // front matter, and the only edges adoption closure may follow;
  // `references` is the full in-family citation graph and pulls in nothing.
  for (const d of drafts) {
    // Shape validity is tracked per field so one malformed set never masks
    // an independent finding in another set on the same draft.
    const fieldOk = {};
    for (const field of ["normative_references", "references", "adoption_requires"]) {
      const arr = d[field];
      if (!Array.isArray(arr)) {
        fail("typed-edges", `${d.slug}: "${field}" must be an array of manifest slugs (empty allowed), got ${JSON.stringify(arr)}`);
        fieldOk[field] = false;
        continue;
      }
      fieldOk[field] = true;
      const seen = new Set();
      for (const slug of arr) {
        if (!manifestSlugs.has(slug)) {
          fail("typed-edges", `${d.slug}: "${field}" entry ${JSON.stringify(slug)} is not a manifest draft slug`);
          fieldOk[field] = false;
        }
        if (slug === d.slug) fail("typed-edges", `${d.slug}: "${field}" lists the draft itself`);
        if (seen.has(slug)) fail("typed-edges", `${d.slug}: "${field}" lists "${slug}" more than once`);
        seen.add(slug);
      }
    }
    if (fieldOk.normative_references && fieldOk.references) {
      const referenceSet = new Set(d.references);
      for (const slug of d.normative_references) {
        if (!referenceSet.has(slug)) {
          fail("typed-edges", `${d.slug}: "normative_references" entry "${slug}" is missing from "references"`);
        }
      }
    }
    // Adoption edges are authored, not extracted, but an unconditional
    // deployment dependency must at least be a normative reference.
    if (fieldOk.adoption_requires && fieldOk.normative_references) {
      const normSet = new Set(d.normative_references);
      for (const slug of d.adoption_requires) {
        if (!normSet.has(slug)) {
          fail("typed-edges", `${d.slug}: "adoption_requires" edge to "${slug}" is not among the draft's normative references; an unconditional deployment dependency must be normatively cited`);
        }
      }
    }
    // Conditional deployment edges: {when, requires}. Targets must at least
    // be cited by the draft.
    if (d.requires_when !== undefined) {
      if (!Array.isArray(d.requires_when)) {
        fail("typed-edges", `${d.slug}: "requires_when" must be an array of {when, requires} objects`);
      } else {
        const refSet = new Set(fieldOk.references ? d.references : []);
        for (const [i, entry] of d.requires_when.entries()) {
          if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
            fail("typed-edges", `${d.slug}: requires_when[${i}] must be an object, got ${JSON.stringify(entry)}`);
            continue;
          }
          if (typeof entry.when !== "string" || entry.when.trim().length === 0) {
            fail("typed-edges", `${d.slug}: requires_when[${i}].when must be a non-empty condition string`);
          }
          if (!Array.isArray(entry.requires) || entry.requires.length === 0) {
            fail("typed-edges", `${d.slug}: requires_when[${i}].requires must be a non-empty array of manifest slugs`);
            continue;
          }
          for (const slug of entry.requires) {
            if (!manifestSlugs.has(slug)) {
              fail("typed-edges", `${d.slug}: requires_when[${i}] targets ${JSON.stringify(slug)}, which is not a manifest draft slug`);
            } else if (fieldOk.references && !refSet.has(slug)) {
              fail("typed-edges", `${d.slug}: requires_when[${i}] targets "${slug}", which the draft does not cite (not in "references")`);
            }
            if (slug === d.slug) fail("typed-edges", `${d.slug}: requires_when[${i}] targets the draft itself`);
          }
        }
      }
    }
    // Drift: both extracted sets must match the draft's own front matter,
    // in both directions.
    if (!onDiskSet.has(d.file)) continue;
    const declared = parseFamilyRefs(readFile(path.join(ROOT, d.file), d.file), manifestSlugs);
    const declaredAll = new Set([...declared.normative, ...declared.informative]);
    const driftPairs = [
      ["normative_references", declared.normative, "normative"],
      ["references", declaredAll, "normative or informative"],
    ];
    for (const [field, truth, kind] of driftPairs) {
      if (!fieldOk[field]) continue;
      const recorded = new Set(d[field]);
      for (const slug of truth) {
        if (!recorded.has(slug)) {
          fail("typed-edges", `${d.slug}: front matter declares ${kind} I-D.${slug}, but manifest "${field}" omits it`);
        }
      }
      for (const slug of recorded) {
        if (!truth.has(slug)) {
          fail("typed-edges", `${d.slug}: manifest "${field}" lists "${slug}", but the draft's front matter has no ${kind} reference to it`);
        }
      }
    }
  }

  // (o) Groups: the enum is well-formed, every draft's `group` is in it, and
  // the draft is named under its group's "###" section in DRAFTS.md's
  // catalog — the placement semantics the retired README adoption map used
  // to carry. GROUP_SECTION_TITLES is imported from
  // generate-drafts-index.mjs, which also uses it to render the generated
  // index's "Group" column, so the two cannot name a group differently.
  validateEnumArray("groups", "groups", manifest.groups);
  const validGroups = new Set(Array.isArray(manifest.groups) ? manifest.groups : []);
  for (const g of validGroups) {
    if (!(g in GROUP_SECTION_TITLES)) {
      fail("groups", `group "${g}" has no DRAFTS.md section title mapping in this checker; add it to GROUP_SECTION_TITLES`);
    }
  }
  const groupSections = {};
  for (const [g, title] of Object.entries(GROUP_SECTION_TITLES)) {
    if (!validGroups.has(g)) continue;
    const section = extractSection(draftsDoc, (t, l) => l === 3 && t === title);
    if (section === null) {
      fail("groups", `DRAFTS.md has no "### ${title}" section for group "${g}"`);
      continue;
    }
    groupSections[g] = section;
  }
  for (const d of drafts) {
    if (!validGroups.has(d.group)) {
      fail("groups", `${d.slug}: group ${JSON.stringify(d.group)} is not one of ${JSON.stringify([...validGroups])}`);
      continue;
    }
    const section = groupSections[d.group];
    if (section !== undefined && !containsToken(section, d.slug)) {
      fail("groups", `${d.slug}: not named under DRAFTS.md's "### ${GROUP_SECTION_TITLES[d.group]}" section, where its group "${d.group}" places it`);
    }
  }

  // (p) Retired vocabulary: "the core" as a name for the OAuth binding is
  // retired (D122); the binding is "the OAuth binding" family-wide, or "the
  // issuance profile" inside its OAuth companions. The OAuth binding's own
  // document is exempt (its adjectival self-descriptions and Document
  // History are sanctioned). Adjectival uses survive via ALLOWED followers;
  // anything else must be a deliberate, listed exception.
  const RETIRED_CORE_ALLOWLIST = [
    // A vitest test NAME recorded in a conformance row: implementation
    // namespace, renaming it requires renaming the test.
    { file: "conformance-manifest.json", near: "core test vector exactly" },
  ];
  const ALLOWED_CORE_FOLLOWERS = /^\s(?:evaluation|record\b|principle|enforcement\stier)/;
  const retiredSurfaces = [
    ...onDisk.filter((f) => f !== "draft-mcguinness-oauth-mission.md"),
    "README.md",
    "DRAFTS.md",
    "DEPENDENCIES.md",
    "CONTRIBUTING.md",
    "conformance-manifest.json",
  ];
  for (const f of retiredSurfaces) {
    const norm = readFile(path.join(ROOT, f), f).replace(/\s+/g, " ");
    const re = /\b(?:[Tt]he|OAuth) core\b|\bCore's\b/g;
    let mm;
    while ((mm = re.exec(norm))) {
      if (ALLOWED_CORE_FOLLOWERS.test(norm.slice(mm.index + mm[0].length))) continue;
      const ctx = norm.slice(Math.max(0, mm.index - 30), mm.index + mm[0].length + 45);
      if (RETIRED_CORE_ALLOWLIST.some((a) => a.file === f && ctx.includes(a.near))) continue;
      fail(
        "retired-vocab",
        `${f}: retired vocabulary ${JSON.stringify(mm[0])} near "...${ctx}..."; say "the OAuth binding" (or, inside its OAuth companions, "the issuance profile"), or add a deliberate RETIRED_CORE_ALLOWLIST entry`
      );
    }
  }

  // (q) External-normative inventory (fix-batch, Aug 2026): DEPENDENCIES.md
  // is hand-maintained prose, and its dependency-stability claims drifted
  // when a reference was reclassified. The generated marker block pins the
  // machine truth: the set of NON-family I-Ds any draft cites normatively,
  // extracted from front matter, must match the block exactly, so a
  // reclassification forces a DEPENDENCIES.md touch (and a human re-reads
  // the prose beside it).
  {
    const extIds = new Map();
    for (const f of fs.readdirSync(ROOT)) {
      if (!f.startsWith("draft-mcguinness-") || !f.endsWith(".md")) continue;
      const text = readFile(path.join(ROOT, f), f);
      const fmEnd = text.indexOf("\n--- abstract");
      const head = fmEnd > 0 ? text.slice(0, fmEnd) : text.slice(0, 8000);
      const m = head.match(/^normative:[ \t]*\r?\n([\s\S]*?)^(?:informative:|--- )/m);
      if (!m) continue;
      const re = /^  I-D\.((?!draft-mcguinness)[a-zA-Z0-9.-]+):/gm;
      let mm;
      while ((mm = re.exec(m[1]))) {
        const short = f.slice("draft-mcguinness-".length, -3);
        if (!extIds.has(mm[1])) extIds.set(mm[1], []);
        extIds.get(mm[1]).push(short);
      }
    }
    const expected = [
      "<!-- external-normative-ids: BEGIN (generated; validated by scripts/check-family-manifest.mjs) -->",
      ...[...extIds.keys()].sort().map(
        (name) => `- I-D.${name} (cited normatively by: ${extIds.get(name).sort().join(", ")})`,
      ),
      "<!-- external-normative-ids: END -->",
    ].join("\n");
    const dep = readFile(path.join(ROOT, "DEPENDENCIES.md"), "DEPENDENCIES.md");
    const bm = dep.match(/<!-- external-normative-ids: BEGIN[\s\S]*?END -->/);
    if (!bm) {
      fail("external-normative", "DEPENDENCIES.md: the generated external-normative-ids block is missing");
    } else if (bm[0] !== expected) {
      fail(
        "external-normative",
        `DEPENDENCIES.md: the external-normative-ids block is stale; regenerate it to:\n${expected}`,
      );
    }
  }

  // (r) No Status sections (#643 introduced them; retired since): a
  // draft's standing (role, maturity, maintenance, adoption trigger,
  // requires) is catalog metadata in DRAFTS.md's generated index, and its
  // applicability is stated in its Introduction. No draft carries a
  // family-status block or a top-level "# Status:" section
  // (validateNoStatusSections in scripts/generate-drafts-index.mjs).
  for (const e of validateNoStatusSections(ROOT)) fail("doc-status", e);

  // (w) Role axis (#707 ruling): `role` must be one of
  // core/adapter-binding/companion/guide, and must match its derivation
  // (roleFor(), scripts/generate-drafts-index.mjs) exactly: core is the
  // substrate kernel alone, adapter-binding is exactly the Mission Substrate
  // Statement/Assessment registry (BINDING_SLUGS), guide is exactly every
  // category:info document, companion is everything else. A future draft
  // that adds itself to a registry, or ships with category: info, therefore
  // cannot silently carry the wrong role.
  const VALID_ROLES = new Set(["core", "adapter-binding", "companion", "guide"]);
  let coreCount = 0;
  for (const d of drafts) {
    if (!VALID_ROLES.has(d.role)) {
      fail("role-axis", `${d.slug}: role "${d.role}" is not one of ${JSON.stringify([...VALID_ROLES])}`);
      continue;
    }
    if (d.role === "core") coreCount += 1;
    const derived = roleFor(d);
    if (d.role !== derived) {
      fail("role-axis", `${d.slug}: role "${d.role}" does not match its derivation ("${derived}"): core is "${CORE_SLUG}" alone, adapter-binding is exactly ${JSON.stringify(BINDING_SLUGS)}, guide is exactly every category:info document, companion is everything else`);
    }
    // The guide <-> not_applicable pairing is a biconditional: a guide has
    // no protocol maturity to claim, and nothing else is exempted from
    // claiming one, so the pairing cannot drift silently in either direction.
    if (d.role === "guide" && d.spec_maturity !== "not_applicable") {
      fail("role-axis", `${d.slug}: role "guide" requires spec_maturity "not_applicable", found "${d.spec_maturity}"`);
    }
    if (d.role !== "guide" && d.spec_maturity === "not_applicable") {
      fail("role-axis", `${d.slug}: spec_maturity "not_applicable" is reserved for role "guide", found role "${d.role}"`);
    }
  }
  if (coreCount !== 1) {
    fail("role-axis", `expected exactly one draft with role "core" (the substrate kernel, "${CORE_SLUG}"), found ${coreCount}`);
  }

  // (x) Spec-maturity axis (#707 ruling): `spec_maturity` must be one of
  // candidate/experimental/sketch/not_applicable. (The guide <-> not_applicable
  // pairing itself is validated above, under (w), alongside role.)
  const VALID_SPEC_MATURITIES = new Set(["candidate", "experimental", "sketch", "not_applicable"]);
  for (const d of drafts) {
    if (!VALID_SPEC_MATURITIES.has(d.spec_maturity)) {
      fail("spec-maturity-axis", `${d.slug}: spec_maturity "${d.spec_maturity}" is not one of ${JSON.stringify([...VALID_SPEC_MATURITIES])}`);
    }
  }

  // (y) Candidate honesty (#707 ruling, the review's named contradiction
  // class): a document claiming `spec_maturity: "candidate"` must not
  // contain prose, inside its own Introduction, admitting that its
  // own interface is not yet stable. Scoped to a self-referential subject
  // ("this document/profile/specification/binding/draft ... is ...") so a
  // criterion-5 disclosure about an EXTERNAL dependency's instability (e.g.
  // "depends on an early Internet-Draft that is not ratified") does not
  // trip it: that sentence's grammatical subject is the external draft, not
  // "this document", and disclosing it is required, not dishonest.
  for (const d of drafts) {
    if (d.spec_maturity !== "candidate") continue;
    const text = readFile(path.join(ROOT, d.file), d.file);
    const head = text.match(/^# Introduction[^\n]*$/m);
    // The Introduction is where a draft states its applicability, so it is
    // where a self-claim of instability would sit. No Introduction means
    // nothing to scan.
    if (!head) continue;
    const start = text.indexOf(head[0]) + head[0].length;
    const rest = text.slice(start);
    const nextHead = rest.search(/^# [^#\n]/m);
    const section = nextHead === -1 ? rest : rest.slice(0, nextHead);
    const m = section.match(UNSTABLE_SELF_CLAIM);
    if (m) {
      fail(
        "candidate-honesty",
        `${d.file}: spec_maturity is "candidate" but its own Introduction admits its interface is not stable ("...${section.slice(Math.max(0, m.index - 30), m.index + m[0].length + 20)}..."); either the prose is stale or the manifest overclaims`,
      );
    }
  }

  // (z) Candidate gate (#723 review response): the five-criterion candidate
  // gate as structured, resolvable evidence in candidate-gate.json, not
  // prose inference. (y)'s regex above stays a useful contradiction
  // tripwire on top of this, not the gate itself: a document can fail (z)
  // with entirely honest prose (candidate-gate.json's whole point is that
  // "looks fine" is not "is attested"). See generate-drafts-index.mjs's
  // validateCandidateGate() for the full rule.
  for (const e of validateCandidateGate(ROOT)) fail("candidate-gate", e);

  // (s) Conventions anchor stability: every Conventions heading carries an
  // explicit kramdown anchor, so cross-document links never depend on a
  // generated slug. Uniform slugs are NOT required (published fragments on
  // pre-existing anchors stay stable); presence is.
  for (const f of fs.readdirSync(ROOT)) {
    if (!f.startsWith("draft-mcguinness-") || !f.endsWith(".md")) continue;
    const text = readFile(path.join(ROOT, f), f);
    for (const line of text.split("\n")) {
      if (/^#{1,2} Conventions and (Terminology|Definitions)\b/.test(line) && !line.includes("{#")) {
        fail("conventions-anchor", `${f}: Conventions heading lacks an explicit anchor: ${line}`);
      }
    }
  }

  // (t) Mapping Assessment pins: see validateAssessmentPin() above.
  for (const e of validateAssessmentPin({
    assessmentText: readFile(path.join(ROOT, ASSESSMENT_FILE), ASSESSMENT_FILE),
    substrateBytes: fs.readFileSync(path.join(ROOT, ASSESSED_SUBSTRATE_FILE)),
    showAtCommit: (commit, file) => {
      try {
        return execFileSync("git", ["show", `${commit}:${file}`], {
          cwd: ROOT,
          maxBuffer: 1024 * 1024 * 64,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch {
        return null;
      }
    },
  })) {
    fail("assessment-pin", e);
  }

  // (u) Binding packages: README.md's "Find your path" generated "Minimum
  // package" table must match what the manifest's adoption_requires closure
  // computes for each binding (#709). This is the successor to the retired
  // README adoption map's coverage: rather than a hand-authored table
  // checked for placement, the reader-visible package is machine-generated
  // and this check is a straight freshness comparison, the same shape as
  // (l) for DRAFTS.md's index.
  for (const e of validateBindingPackages(ROOT)) fail("binding-packages", e);

  // (v) Catalog stacks: DRAFTS.md's "Reference stacks" table must match what
  // the manifest's `reference_stacks` object computes (#709 review, P2: the
  // catalog the README's one link points at must itself expose the
  // assurance-level/reference-stack axis as generated content, not leave it
  // absent). Same shape as (l) and (u).
  for (const e of validateReferenceStacks(ROOT)) fail("catalog-stacks", e);

  // (ab) Wire names: CONTRIBUTING's Wire Names Convention, checked on IANA
  // declarations only, with existing names grandfathered explicitly.
  const wireDrafts = onDisk.map((f) => ({ slug: f.replace(/\.md$/, ""), text: fs.readFileSync(path.join(ROOT, f), "utf8") }));
  for (const e of validateWireNames(wireDrafts)) fail("wire-names", e);

  if (errors.length > 0) {
    console.error(`family-manifest check FAILED with ${errors.length} finding(s):
`);
    for (const e of errors) console.error(`  - ${e}`);
    console.error("");
    process.exit(1);
  }

  console.log(`family-manifest check OK: ${drafts.length} drafts, no drift detected.`);

  // Chained sub-check (#554): the Mission Substrate Statement structural
  // tripwire runs under this entry point so it rides the existing CI step;
  // its own findings and exit code stand on their own.
  const sub = spawnSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "check-substrate-statements.mjs")], { stdio: "inherit" });
  // Chained sub-check (#838): the AAuth management draft's JSON examples
  // validate against the members its operations require.
  const examples = spawnSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "check-aauth-management-examples.mjs")], { stdio: "inherit" });
  // Chained sub-check (#1169): the AAuth binding's Mission Reference
  // projection, its carrier table and four-party example, against the
  // acceptance fixtures.
  const projection = spawnSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "check-aauth-reference-projection.mjs")], { stdio: "inherit" });
  // Chained sub-check (#1188): every sha-256 base64url value in the drafts
  // is canonically encoded (zero pad bits).
  const digests = spawnSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "check-canonical-digests.mjs")], { stdio: "inherit" });
  // Chained sub-check (#1176 item 5): the baseline Mission fixture and its
  // README's variant table are what the generator builds.
  const baseline = spawnSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "generate-baseline-fixture.mjs"), "--check"], { stdio: "inherit" });
  // Chained sub-check (#2009 P4): the OAuth binding's core-standalone example
  // fixture is what its generator builds, after reproducing the binding's
  // integrity-anchor test vectors.
  const standalone = spawnSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "generate-core-standalone-fixture.mjs"), "--check"], { stdio: "inherit" });
  // Chained sub-check (#2009 P4, plan step 7): the binding's displayed
  // payment examples agree with that fixture.
  const display = spawnSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "check-core-standalone-display.mjs")], { stdio: "inherit" });
  process.exit((sub.status ?? 1) || (examples.status ?? 1) || (projection.status ?? 1) || (digests.status ?? 1) || (baseline.status ?? 1) || (standalone.status ?? 1) || (display.status ?? 1));
}

// Guarded the same way as generate-drafts-index.mjs and
// check-substrate-statements.mjs: importing HAND_TYPED_COUNT or
// UNSTABLE_SELF_CLAIM (scripts/test-family-manifest.mjs does) must never run
// this file's own full validation as an import side effect; only running it
// directly does.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
