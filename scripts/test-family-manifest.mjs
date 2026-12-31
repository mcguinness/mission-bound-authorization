#!/usr/bin/env node
// Fixture tests for the family-manifest tooling (#723 review response, P2:
// "the described mutation tests were manually injected and reverted; no
// test fixtures preserve them"). Dependency-free (Node core's node:assert
// and node:test), string/object fixtures rather than file mutation on the
// real repository. Covers role derivation, each candidate-gate criterion
// (including "a candidate with a Conformance heading but no requirement
// inventory fails"), the unstable-self-claim and hand-typed-count regex
// tripwires (both positive and negative cases, proving the external-
// dependency disclosure is distinguished from a self-contradiction), and
// generated-block drift detection.
//
// Usage: node scripts/test-family-manifest.mjs

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { roleFor, maturityDisplay, CORE_SLUG, BINDING_SLUGS, validateCandidateGate, loadConformanceCounts, validateNoStatusSections } from "./generate-drafts-index.mjs";
import { HAND_TYPED_COUNT, UNSTABLE_SELF_CLAIM, parseFrontMatterTitle, parseFamilyRefTitles, validateWireNames, GRANDFATHERED_WIRE_NAMES, MISSION_COMPONENT, validateAssessmentPin, citedBindingTitles, headingTitles, frontMatterReference, snapshotTargetFindings, ASSESSMENT_FILE, ASSESSED_SUBSTRATE_FILE } from "./check-family-manifest.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

// ---------------------------------------------------------------------
// Fixture repo builder: a throwaway git repository (candidate-gate's
// commit-existence check shells out to `git cat-file`, so a fixture needs
// real git history, not just files on disk) with a minimal
// family-manifest.json / conformance-manifest.json / candidate-gate.json
// and one draft file, patchable per test via overrides.
// ---------------------------------------------------------------------
// Fixed and exported so a test can reference it while BUILDING the
// arguments to makeFixtureRepo() (e.g. `conformanceRequirements: [{ spec:
// FIXTURE_FILE, ... }]`) without a circular reference to that call's own
// return value.
const FIXTURE_FILE = "draft-fixture-example.md";

// `gateOverrides` may be a plain object, or a function `(firstCommit) =>
// object` for the common case of a gate record that must cite a real,
// already-existing commit SHA (candidate-gate.json can never validly cite
// its own not-yet-made commit, so this makes an initial commit first, then
// lets the caller's function reference that commit's now-real SHA when
// building the record actually written to disk).
function makeFixtureRepo({ draftBody, familyOverrides = {}, conformanceRequirements = [], gateOverrides = {} } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "family-manifest-test-"));
  execFileSync("git", ["init", "-q"], { cwd: root });
  execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: root });
  execFileSync("git", ["config", "user.name", "Test"], { cwd: root });

  const draftFile = FIXTURE_FILE;
  fs.writeFileSync(path.join(root, draftFile), draftBody);

  const family = {
    drafts: [
      {
        file: draftFile,
        slug: "draft-fixture-example",
        title: "Fixture Example",
        category: "std",
        role: "companion",
        spec_maturity: "candidate",
        maintenance: "active",
        group: "lifecycle",
        verbs: ["govern"],
        summary: "A fixture draft for candidate-gate testing.",
        pull_when: "Never; this is a test fixture.",
        adoption_alias: "fixture",
        normative_references: [],
        adoption_requires: [],
        references: [],
        ...familyOverrides,
      },
    ],
  };
  fs.writeFileSync(path.join(root, "family-manifest.json"), JSON.stringify(family, null, 1));

  const conformance = {
    requirements: conformanceRequirements,
    source: { specs: {} },
  };
  // Any requirement naming this draft's file implies an audited source.specs
  // entry, mirroring the real manifest's own invariant (checked elsewhere;
  // not re-validated by this fixture builder).
  for (const r of conformanceRequirements) {
    if (!conformance.source.specs[r.spec]) {
      conformance.source.specs[r.spec] = { revision: "0".repeat(40), content_sha256: "0".repeat(64) };
    }
  }
  fs.writeFileSync(path.join(root, "conformance-manifest.json"), JSON.stringify(conformance, null, 1));

  // First pass: an empty gate record, just to establish a real commit.
  fs.writeFileSync(path.join(root, "candidate-gate.json"), JSON.stringify({ decide_issue_scope: {}, documents: {} }, null, 1));
  execFileSync("git", ["add", "-A"], { cwd: root });
  execFileSync("git", ["commit", "-q", "-m", "fixture: initial"], { cwd: root });
  const firstCommit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root }).toString().trim();

  // Second pass: the caller's real gate record, now free to cite firstCommit.
  // A record identical to the first pass's placeholder (both empty) leaves
  // nothing to commit; that is a valid fixture (some tests want no gate
  // record at all), not an error, so the second commit is best-effort.
  const resolvedOverrides = typeof gateOverrides === "function" ? gateOverrides(firstCommit) : gateOverrides;
  const gate = { decide_issue_scope: {}, documents: {}, ...resolvedOverrides };
  fs.writeFileSync(path.join(root, "candidate-gate.json"), JSON.stringify(gate, null, 1));
  execFileSync("git", ["add", "-A"], { cwd: root });
  const status = execFileSync("git", ["status", "--porcelain"], { cwd: root }).toString();
  if (status.trim().length > 0) {
    execFileSync("git", ["commit", "-q", "-m", "fixture: gate record"], { cwd: root });
  }

  return { root, draftFile, commit: firstCommit };
}

function cleanup(root) {
  fs.rmSync(root, { recursive: true, force: true });
}

// Writes a fixture audit-report file at root/relPath and returns its
// sha256 hex digest, for building a requirement_inventory.report fixture
// (#727 review: an attestation must name a durable, versioned report, not
// only a commit SHA). Not committed to the fixture's git repo: report.path
// existence is a plain fs.existsSync check, independent of the
// commit-existence checks that need real git history.
function writeFixtureReport(root, relPath, content) {
  const p = path.join(root, relPath);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, content);
  return crypto.createHash("sha256").update(content).digest("hex");
}
const FIXTURE_REPORT_PATH = "notes/audits/fixture-completeness-audit.md";

// The digest a fixture's report must record: makeFixtureRepo commits the
// draft body in its first commit, which is the commit gate records cite as
// audited_by, so sha256(draftBody) is the audited document's digest there.
const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

const CONFORMANT_BODY = [
  "# Fixture",
  "",
  "# Conformance {#conformance}",
  "",
  "A conforming implementation does whatever the fixture requires.",
  "",
  "~~~",
  "example: true",
  "~~~",
  "",
].join("\n");
const CONFORMANT_SHA = sha256(CONFORMANT_BODY);

// ---------------------------------------------------------------------
// roleFor()
// ---------------------------------------------------------------------

test("roleFor: the substrate kernel is core", () => {
  assert.equal(roleFor({ slug: CORE_SLUG, category: "std" }), "core");
});

test("roleFor: every BINDING_SLUGS entry is adapter-binding", () => {
  assert.ok(BINDING_SLUGS.length > 0, "BINDING_SLUGS must be non-empty for this test to mean anything");
  for (const slug of BINDING_SLUGS) {
    assert.equal(roleFor({ slug, category: "std" }), "adapter-binding");
  }
});

test("roleFor: a category:info document is guide", () => {
  assert.equal(roleFor({ slug: "draft-fixture-guide", category: "info" }), "guide");
});

test("roleFor: everything else is companion", () => {
  assert.equal(roleFor({ slug: "draft-fixture-companion", category: "std" }), "companion");
  assert.equal(roleFor({ slug: "draft-fixture-companion-exp", category: "exp" }), "companion");
});

// ---------------------------------------------------------------------
// maturityDisplay()
// ---------------------------------------------------------------------

test("maturityDisplay: candidate/experimental/sketch render verbatim", () => {
  assert.equal(maturityDisplay("candidate"), "candidate");
  assert.equal(maturityDisplay("experimental"), "experimental");
  assert.equal(maturityDisplay("sketch"), "sketch");
});

test("maturityDisplay: not_applicable renders as its own word, never folded into role's 'guide'", () => {
  // Regression test for the bug caught before the #723 submission: an
  // earlier draft of this function took a `role` argument and collapsed
  // not_applicable back into "guide", re-mixing the two axes in the one
  // place meant to keep them apart.
  assert.equal(maturityDisplay("not_applicable"), "not applicable");
  assert.equal(maturityDisplay.length, 1, "maturityDisplay must take spec_maturity alone, not a role argument");
});

test("maturityDisplay: an unknown value has no display word", () => {
  assert.equal(maturityDisplay("bogus"), null);
});

// ---------------------------------------------------------------------
// UNSTABLE_SELF_CLAIM (check (y)'s tripwire)
// ---------------------------------------------------------------------

test("UNSTABLE_SELF_CLAIM: fires on a self-referential interface-instability claim", () => {
  const text = "so this profile is not yet a stable interface and will track the substrate as it evolves.";
  assert.match(text, UNSTABLE_SELF_CLAIM);
});

test("UNSTABLE_SELF_CLAIM: does NOT fire on an external-dependency disclosure (criterion 5)", () => {
  // The exact discriminating case the review's P2 named: a valid disclosure
  // about a cited draft's instability must not read as this document
  // contradicting itself.
  const text = "It depends normatively on an early Internet-Draft that is not ratified and whose details may change.";
  assert.doesNotMatch(text, UNSTABLE_SELF_CLAIM);
});

test("UNSTABLE_SELF_CLAIM: does NOT fire on a deployment-experience disclosure", () => {
  // mission-mandate.md's actual sentence: subject is deployment/implementation
  // experience, not this document's own interface.
  const text = "The artifact itself is not yet exercised in deployment, so an implementer validates the verification steps and failure taxonomy against real cross-domain use before relying on them.";
  assert.doesNotMatch(text, UNSTABLE_SELF_CLAIM);
});

// ---------------------------------------------------------------------
// HAND_TYPED_COUNT (check (m)'s tripwire)
// ---------------------------------------------------------------------

test("HAND_TYPED_COUNT: fires on a hyphenated document count", () => {
  assert.match("not a request to standardize a 42-document suite", HAND_TYPED_COUNT);
});

test("HAND_TYPED_COUNT: fires on a spaced document count", () => {
  assert.match("Runtime-Enforced is 4 documents", HAND_TYPED_COUNT);
});

test("HAND_TYPED_COUNT: does NOT fire on a spelled-out count", () => {
  assert.doesNotMatch("the kernel contract first, then its five peer bindings", HAND_TYPED_COUNT);
});

// ---------------------------------------------------------------------
// parseFrontMatterTitle() / parseFamilyRefTitles() (check (aa)'s parsers)
// ---------------------------------------------------------------------

const TITLE_FIXTURE = [
  "---",
  'title: "Mission Example for OAuth 2.0"',
  'abbrev: "OAuth Mission Example"',
  "normative:",
  "  I-D.draft-mcguinness-oauth-mission:",
  '    title: "Mission-Bound Authorization for OAuth 2.0"',
  "    target: https://example.com/oauth-mission",
  "informative:",
  "  I-D.draft-mcguinness-mission-audit:",
  "    title: Mission Audit",
  "",
  "  I-D.draft-mcguinness-mission-audit-03:",
  '    title: "Mission Transparency"',
  "  I-D.draft-mcguinness-oauth-actor-profile:",
  '    title: "Not a family draft"',
  "  I-D.draft-mcguinness-mission-harness:",
  "    target: https://example.com/harness",
  "--- abstract",
  "",
  "Body.",
  "",
].join("\n");
const TITLE_SLUGS = new Set(["draft-mcguinness-oauth-mission", "draft-mcguinness-mission-audit", "draft-mcguinness-mission-harness"]);

test("parseFrontMatterTitle: reads the title with its YAML quotes removed", () => {
  assert.equal(parseFrontMatterTitle(TITLE_FIXTURE), "Mission Example for OAuth 2.0");
  assert.equal(parseFrontMatterTitle("---\ntitle: Bare Title\n---\n"), "Bare Title");
  assert.equal(parseFrontMatterTitle("---\nabbrev: x\n---\n"), null);
});

test("parseFamilyRefTitles: family entries with their titles, quoted or bare, null when absent", () => {
  assert.deepEqual(parseFamilyRefTitles(TITLE_FIXTURE, TITLE_SLUGS), [
    { slug: "draft-mcguinness-oauth-mission", title: "Mission-Bound Authorization for OAuth 2.0" },
    { slug: "draft-mcguinness-mission-audit", title: "Mission Audit" },
    { slug: "draft-mcguinness-mission-harness", title: null },
  ]);
});

test("parseFamilyRefTitles: a revision-pinned key and a non-family I-D are not compared", () => {
  const slugs = parseFamilyRefTitles(TITLE_FIXTURE, TITLE_SLUGS).map((r) => r.slug);
  assert.ok(!slugs.includes("draft-mcguinness-mission-audit-03"));
  assert.ok(!slugs.includes("draft-mcguinness-oauth-actor-profile"));
});

test("title drift: the real repository's drafts and family references carry manifest titles", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "family-manifest.json"), "utf8"));
  const titleBySlug = new Map(manifest.drafts.map((d) => [d.slug, d.title]));
  const drift = [];
  for (const d of manifest.drafts) {
    const text = fs.readFileSync(path.join(REPO_ROOT, d.file), "utf8");
    if (parseFrontMatterTitle(text) !== d.title) drift.push(`${d.file}: front matter`);
    for (const ref of parseFamilyRefTitles(text, new Set(titleBySlug.keys()))) {
      if (ref.title !== titleBySlug.get(ref.slug)) drift.push(`${d.file}: ${ref.slug}`);
    }
  }
  assert.deepEqual(drift, []);
});

// ---------------------------------------------------------------------
// validateNoStatusSections(): retired Status content
// ---------------------------------------------------------------------

test("validateNoStatusSections: a draft with no Status content passes, including a protocol section named Status", () => {
  const { root } = makeFixtureRepo({ draftBody: "# Introduction\n\nIntro.\n\n# Status Operation {#status}\n\nA caller reads status.\n" });
  try {
    assert.deepEqual(validateNoStatusSections(root), []);
  } finally {
    cleanup(root);
  }
});

test("validateNoStatusSections: a family-status block or a \"# Status:\" section fails", () => {
  const { root } = makeFixtureRepo({
    draftBody: [
      "# Introduction",
      "",
      "# Status: An Optional Profile {#doc-status}",
      "",
      "<!-- family-status: BEGIN (generated from family-manifest.json; exact-matched by scripts/check-family-manifest.mjs) -->",
      "Role: companion.",
      "<!-- family-status: END -->",
      "",
    ].join("\n"),
  });
  try {
    const findings = validateNoStatusSections(root);
    assert.ok(findings.some((f) => f.includes("family-status block")), `expected a block finding, got: ${JSON.stringify(findings)}`);
    assert.ok(findings.some((f) => f.includes("# Status:")), `expected a heading finding, got: ${JSON.stringify(findings)}`);
  } finally {
    cleanup(root);
  }
});

// ---------------------------------------------------------------------
// validateCandidateGate(): each of the five criteria, isolated
// ---------------------------------------------------------------------

test("candidate-gate: passes when all five criteria are genuinely satisfied", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: {
            attested: true,
            audited_by: commit,
            report: { path: FIXTURE_REPORT_PATH, document_sha256: CONFORMANT_SHA },
          },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    writeFixtureReport(root, FIXTURE_REPORT_PATH, "fixture audit report body");
    assert.deepEqual(validateCandidateGate(root), []);
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: attested without a report fails criterion 1 (#727 review: a SHA alone is not auditable)", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: { attested: true, audited_by: commit }, // no report field
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("report")), `expected a report finding, got: ${JSON.stringify(findings)}`);
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: a report with a malformed document_sha256 fails", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: {
            attested: true,
            audited_by: commit,
            report: { path: FIXTURE_REPORT_PATH, document_sha256: "not-a-hex-digest" },
          },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    writeFixtureReport(root, FIXTURE_REPORT_PATH, "fixture audit report body");
    const findings = validateCandidateGate(root);
    assert.ok(
      findings.some((f) => f.includes("document_sha256")),
      `expected a document_sha256 finding, got: ${JSON.stringify(findings)}`,
    );
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: a report naming a missing path fails", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: {
            attested: true,
            audited_by: commit,
            report: { path: "notes/audits/does-not-exist.md", document_sha256: CONFORMANT_SHA },
          },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  // Deliberately never written to disk.
  try {
    const findings = validateCandidateGate(root);
    assert.ok(
      findings.some((f) => f.includes("report.path")),
      `expected a report.path finding, got: ${JSON.stringify(findings)}`,
    );
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: a stale report document_sha256 warns but still passes", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }], // source.specs content_sha256 is "0".repeat(64)
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: {
            attested: true,
            audited_by: commit,
            // True at the audit commit (it pairs with audited_by), but not
            // the "0".repeat(64) conformance-manifest.json records for
            // FIXTURE_FILE: the pinned document has moved on since the
            // report was written.
            report: { path: FIXTURE_REPORT_PATH, document_sha256: CONFORMANT_SHA },
          },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  const originalWarn = console.warn;
  let warned = false;
  console.warn = (...args) => {
    warned = true;
    originalWarn.apply(console, args);
  };
  try {
    writeFixtureReport(root, FIXTURE_REPORT_PATH, "fixture audit report body, now stale relative to the pin");
    assert.deepEqual(validateCandidateGate(root), [], "staleness must never fail the gate");
    assert.ok(warned, "expected a printed staleness warning");
  } finally {
    console.warn = originalWarn;
    cleanup(root);
  }
});

test("candidate-gate: a document_sha256 that is not the draft's digest at audited_by fails (PR #857 review)", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: {
            attested: true,
            audited_by: commit,
            // Well-formed, but not sha256 of the draft at the audit commit.
            report: { path: FIXTURE_REPORT_PATH, document_sha256: "1".repeat(64) },
          },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    writeFixtureReport(root, FIXTURE_REPORT_PATH, "fixture audit report body");
    const findings = validateCandidateGate(root);
    assert.ok(
      findings.some((f) => f.includes("must name the same audited bytes")),
      `expected a pairing finding, got: ${JSON.stringify(findings)}`,
    );
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: a Conformance heading alone does not satisfy criterion 1 (the review's own resource-access counterexample)", () => {
  // This is the exact shape the review named: a real Conformance section
  // and real (if todo) conformance-manifest rows, but no recorded,
  // verified completeness attestation.
  const { root, draftFile } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "todo" }],
    gateOverrides: { documents: {} }, // no requirement_inventory recorded at all
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.length > 0, "expected at least one finding");
    assert.ok(
      findings.some((f) => f.includes("criterion 1")),
      `expected a criterion 1 finding, got: ${JSON.stringify(findings)}`,
    );
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: criterion 1 fails when the spec has no source.specs entry at all", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [], // zero rows anywhere -> no source.specs entry
    gateOverrides: {
      documents: {
        "draft-fixture-example": {
          requirement_inventory: { attested: true, audited_by: "0".repeat(40) },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    },
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("no source.specs entry")));
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: criterion 1 fails when audited_by does not resolve to a real commit", () => {
  const { root, draftFile } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: {
      documents: {
        "draft-fixture-example": {
          requirement_inventory: { attested: true, audited_by: "f".repeat(40) }, // well-formed, does not exist
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    },
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("does not resolve to a commit")));
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: criterion 2 fails when a scoped decide issue has no resolution", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      decide_issue_scope: { "999": { title: "Fixture decide issue", slugs: ["draft-fixture-example"] } },
      documents: {
        "draft-fixture-example": {
          requirement_inventory: { attested: true, audited_by: commit },
          decide_resolutions: [], // #999 is scoped to this slug but never resolved
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("#999") && f.includes("criterion 2")));
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: criterion 2 passes when the scoped issue is resolved_in_tree with a real commit", () => {
  const { root } = makeFixtureRepo({
    draftBody: CONFORMANT_BODY,
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      decide_issue_scope: { "999": { title: "Fixture decide issue", slugs: ["draft-fixture-example"] } },
      documents: {
        "draft-fixture-example": {
          requirement_inventory: {
            attested: true,
            audited_by: commit,
            report: { path: FIXTURE_REPORT_PATH, document_sha256: CONFORMANT_SHA },
          },
          decide_resolutions: [{ issue: 999, status: "resolved_in_tree", commit }],
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    writeFixtureReport(root, FIXTURE_REPORT_PATH, "fixture audit report body");
    assert.deepEqual(validateCandidateGate(root), []);
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: criterion 3 fails without a Conformance-titled section", () => {
  const { root } = makeFixtureRepo({
    draftBody: "# Fixture\n\nNo conformance section at all.\n\n~~~\nexample: true\n~~~\n",
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: { attested: true, audited_by: commit },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("criterion 3")));
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: criterion 4 fails with no examples and no waiver", () => {
  const { root } = makeFixtureRepo({
    draftBody: "# Fixture\n\n# Conformance {#conformance}\n\nNo artwork block here.\n",
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: { attested: true, audited_by: commit },
          decide_resolutions: [],
          examples_waiver: null,
        },
      },
    }),
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("criterion 4")));
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: criterion 4 passes with no examples but a recorded, non-empty waiver (the aauth-mission-expiry case)", () => {
  const { root } = makeFixtureRepo({
    draftBody: "# Fixture\n\n# Conformance {#conformance}\n\nNo artwork block here.\n",
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: {
            attested: true,
            audited_by: commit,
            report: { path: FIXTURE_REPORT_PATH, document_sha256: sha256("# Fixture\n\n# Conformance {#conformance}\n\nNo artwork block here.\n") },
          },
          decide_resolutions: [],
          examples_waiver: { reason: "Single-member format profile; proportionality." },
        },
      },
    }),
  });
  try {
    writeFixtureReport(root, FIXTURE_REPORT_PATH, "fixture audit report body");
    assert.deepEqual(validateCandidateGate(root), []);
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: an empty-string waiver reason does not count as a waiver", () => {
  const { root } = makeFixtureRepo({
    draftBody: "# Fixture\n\n# Conformance {#conformance}\n\nNo artwork block here.\n",
    conformanceRequirements: [{ spec: FIXTURE_FILE, coverage: "tested" }],
    gateOverrides: (commit) => ({
      documents: {
        "draft-fixture-example": {
          requirement_inventory: { attested: true, audited_by: commit },
          decide_resolutions: [],
          examples_waiver: { reason: "" },
        },
      },
    }),
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("criterion 4")));
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: a non-candidate draft is never checked, however broken its gate record", () => {
  const { root } = makeFixtureRepo({
    draftBody: "# Fixture\n\nNothing here at all.\n",
    familyOverrides: { spec_maturity: "experimental" },
    conformanceRequirements: [],
    gateOverrides: { documents: {} },
  });
  try {
    assert.deepEqual(validateCandidateGate(root), []);
  } finally {
    cleanup(root);
  }
});

test("candidate-gate: decide_issue_scope naming an unknown slug is a structural finding, independent of any candidate", () => {
  const { root } = makeFixtureRepo({
    draftBody: "# Fixture\n\nNothing here at all.\n",
    familyOverrides: { spec_maturity: "experimental" },
    conformanceRequirements: [],
    gateOverrides: {
      decide_issue_scope: { "1": { title: "Bogus", slugs: ["draft-does-not-exist"] } },
      documents: {},
    },
  });
  try {
    const findings = validateCandidateGate(root);
    assert.ok(findings.some((f) => f.includes("draft-does-not-exist")));
  } finally {
    cleanup(root);
  }
});

// ---------------------------------------------------------------------
// The real repository: the candidate-gate check must also pass here
// (this is not a substitute for `node scripts/check-family-manifest.mjs`,
// but catches an obviously broken candidate-gate.json early).
// ---------------------------------------------------------------------

test("candidate-gate: the real repository's candidate-gate.json is currently gate-clean", () => {
  assert.deepEqual(validateCandidateGate(REPO_ROOT), []);
});

test("loadConformanceCounts: the real repository's ledger parses and is non-empty", () => {
  const counts = loadConformanceCounts(REPO_ROOT);
  assert.ok(counts.size > 0);
});

// ---------------------------------------------------------------------
// Check (ab): wire names in registries outside the family carry `mission`
// (CONTRIBUTING, Wire Names Convention). String fixtures: one draft per
// case, an IANA Considerations section, and an empty grandfather list
// unless the case is about grandfathering.
// ---------------------------------------------------------------------

const wireDraft = (iana, slug = "draft-fixture") => ({ slug, text: `# Intro\n\nBody.\n\n# IANA Considerations {#iana}\n\n${iana}\n--- back\n` });
const NONE = new Set();

test("wire names: an unprefixed name declared in a shared registry fails", () => {
  const d = wireDraft('This document registers the following in the "OAuth Parameters" registry:\n\n- Name: `widget_id`\n- Parameter Usage Location: token request\n');
  const f = validateWireNames([d], NONE);
  assert.equal(f.length, 1);
  assert.match(f[0], /`widget_id`.*"OAuth Parameters"/);
});

test("wire names: a mission-carrying name in a shared registry passes", () => {
  const d = wireDraft('This document registers the following in the "OAuth Parameters" registry:\n\n- Name: `mission_widget_id`\n\n## OAuth Extensions Error Registration\n\n- Name: `invalid_mission_widget`\n');
  assert.deepEqual(validateWireNames([d], NONE), []);
});

test("wire names: a registry some family draft creates is family-owned, from any draft", () => {
  const creator = wireDraft('IANA is requested to create the "Mission Widget Kinds" registry.\n\n| Value | Semantics |\n|---|---|\n| `plain` | A plain widget. |\n', "draft-creator");
  const user = wireDraft('This document registers the following in the "Mission Widget Kinds" registry:\n\n- Value: `fancy`\n', "draft-user");
  assert.deepEqual(validateWireNames([creator, user], NONE), []);
});

test("wire names: a grandfathered name passes, and a stale grandfather entry is a finding", () => {
  const d = wireDraft('This document registers the following in the "OAuth Parameters" registry:\n\n- `legacy_param` (token request)\n');
  assert.deepEqual(validateWireNames([d], new Set(["draft-fixture|OAuth Parameters|legacy_param"])), []);
  const stale = validateWireNames([d], new Set(["draft-fixture|OAuth Parameters|legacy_param", "draft-fixture|OAuth Parameters|renamed_away"]));
  assert.equal(stale.length, 1);
  assert.match(stale[0], /renamed_away.*remove the entry/);
});

test("wire names (regression): `mission` must be a distinct component, so `permission` fails", () => {
  const d = wireDraft('This document registers the following in the "OAuth Parameters" registry:\n\n- Name: `permission`\n- Name: `mission_widget`\n- Name: `invalid_mission_widget`\n\n## OAuth URI Registration\n\n- URN: `urn:ietf:params:oauth:grant-type:mission-dispatch`\n');
  const f = validateWireNames([d], NONE);
  assert.equal(f.length, 1);
  assert.match(f[0], /`permission`/);
  assert.ok(MISSION_COMPONENT.test("Mission-Reference") && MISSION_COMPONENT.test("https://example.com/mission/x") && !MISSION_COMPONENT.test("missions_x"));
});

test("wire names (regression): a grandfathered exemption covers its registry only, not the same name registered elsewhere", () => {
  const d = wireDraft('This document registers the following in the "OAuth Parameters" registry:\n\n- `legacy_param` (token request)\n\n## JSON Web Token Claims Registration\n\n- Claim Name: `legacy_param`\n');
  const f = validateWireNames([d], new Set(["draft-fixture|OAuth Parameters|legacy_param"]));
  assert.equal(f.length, 1);
  assert.match(f[0], /`legacy_param`.*"JSON Web Token Claims"/);
});

test("wire names (regression): an entry heading nested under a family registry heading keeps that registry", () => {
  const d = wireDraft('## Mission Widget Kinds Registry\n\nIANA is requested to create the "Mission Widget Kinds" registry.\n\n### The plain kind\n\n- Value: `plain`\n');
  assert.deepEqual(validateWireNames([d], NONE), []);
});

test("wire names (regression): registry-creation text inside a fenced example does not exempt real declarations", () => {
  const d = wireDraft('~~~\nIANA is requested to create the "Widget Kinds" registry.\n~~~\n\nThis document registers the following in the "Widget Kinds" registry:\n\n- Value: `plain`\n');
  const f = validateWireNames([d], NONE);
  assert.equal(f.length, 1);
  assert.match(f[0], /`plain`.*"Widget Kinds"/);
});

test("wire names: a URN in prose counts only where the sentence registers it", () => {
  const mentioned = wireDraft('Child creation uses `urn:ietf:params:oauth:grant-type:token-exchange` and no new grant type; the "OAuth URI" registry is unchanged.\n');
  assert.deepEqual(validateWireNames([mentioned], NONE), []);
  const registered = wireDraft('This document registers `urn:ietf:params:oauth:token-type:widget-chain` in the "OAuth URI" registry.\n');
  const f = validateWireNames([registered], NONE);
  assert.equal(f.length, 1);
  assert.match(f[0], /widget-chain.*"OAuth URI"/);
});

test("wire names: a definition-list URN registration is read", () => {
  const d = wireDraft('This document requests registration of the following value in the "OAuth URI" registry:\n\nURN:\n: `urn:ietf:params:oauth:grant-type:widget-dispatch`\n');
  assert.equal(validateWireNames([d], NONE).length, 1);
});

test("wire names: names inside fenced examples and outside IANA Considerations are not declarations", () => {
  const d = { slug: "draft-fixture", text: '# Protocol\n\n- `widget_id`: a member.\n\n# IANA Considerations\n\nIn the "OAuth Parameters" registry:\n\n~~~\n- Name: `example_only`\n~~~\n\n--- back\n' };
  assert.deepEqual(validateWireNames([d], NONE), []);
});

test("wire names: the real repository is clean, and every grandfathered entry is still declared", () => {
  const files = fs.readdirSync(REPO_ROOT).filter((f) => /^draft-.*\.md$/.test(f));
  const drafts = files.map((f) => ({ slug: f.replace(/\.md$/, ""), text: fs.readFileSync(path.join(REPO_ROOT, f), "utf8") }));
  assert.deepEqual(validateWireNames(drafts), []);
  assert.equal(validateWireNames(drafts, NONE).length, GRANDFATHERED_WIRE_NAMES.size);
});

// ---------------------------------------------------------------------
// validateAssessmentPin(): check (t), the Mapping Assessment's pins (#1794,
// D973; the snapshot reference per the #1860 review)
// ---------------------------------------------------------------------

const PIN_SUBSTRATE = Buffer.from("substrate bytes\n");
const PIN_BINDING = Buffer.from("---\ntitle: x\n---\n\n# Conformance {#conformance}\n\n~~~\n# Not A Heading\n~~~\n\n## Binding the Mission to the Grant {#grant-binding}\n");
const PIN_COMMIT = "a".repeat(40);
const PIN_TARGET = `https://github.com/mcguinness/mission-bound-authorization/blob/${PIN_COMMIT}/draft-mcguinness-oauth-mission.md`;
const EDITORS_COPY = "https://mcguinness.github.io/mission-bound-authorization/draft-mcguinness-oauth-mission.html";
const sha256hex = (b) => crypto.createHash("sha256").update(b).digest("hex");

function assessmentFixture({
  substrateDigest = sha256hex(PIN_SUBSTRATE).slice(0, 16),
  commit = PIN_COMMIT,
  digest = sha256hex(PIN_BINDING),
  prose = true,
  cite = 'Section "Binding the Mission to\n  the Grant"',
  citeKey = "OAUTH-BINDING-SNAPSHOT",
  snapshotRef = true,
  target = PIN_TARGET,
  refcontent = `Editor's Draft at commit ${PIN_COMMIT}`,
} = {}) {
  const ref = snapshotRef
    ? ["  OAUTH-BINDING-SNAPSHOT:", '    title: "Mission-Bound Authorization for OAuth 2.0, Editor\'s Draft Snapshot"', `    target: ${target}`, "    author:", "      -", "        ins: K. McGuinness", `    refcontent: "${refcontent}"`]
    : [];
  return [
    "---",
    'title: "An Architecture for Mission-Bound Authorization"',
    "",
    "informative:",
    "  I-D.draft-mcguinness-oauth-mission:",
    '    title: "Mission-Bound Authorization for OAuth 2.0"',
    `    target: ${EDITORS_COPY}`,
    ...ref,
    "",
    "--- abstract",
    "",
    "Abstract.",
    "",
    "--- middle",
    "",
    "# Comparison {#c}",
    "",
    "Elsewhere the document cites {{I-D.draft-mcguinness-oauth-mission}}.",
    "",
    "# OAuth Binding Mapping Assessment {#oauth-statement}",
    "",
    `<!-- assessed-substrate-digest: ${substrateDigest} -->`,
    `<!-- assessed-binding-snapshot: ${commit} ${digest} -->`,
    "",
    prose ? `The snapshot {{OAUTH-BINDING-SNAPSHOT}} is commit \`${commit}\` with digest\n\`${digest}\`.` : "No snapshot named.",
    "",
    `See ({{OAUTH-BINDING-SNAPSHOT}}, Section "Conformance") and ({{${citeKey}}}, ${cite}).`,
    "",
    "# A Worked Composition {#w}",
    "",
  ].join("\n");
}

const pinShow = (bytes) => (commit, file) => (commit === PIN_COMMIT && file === "draft-mcguinness-oauth-mission.md" ? bytes : null);
const pin = (opts = {}, { substrate = PIN_SUBSTRATE, show = pinShow(PIN_BINDING) } = {}) =>
  validateAssessmentPin({ assessmentText: assessmentFixture(opts), substrateBytes: substrate, showAtCommit: show });

test("assessment pin: a correct fixture passes, and the ordinary binding reference outside the appendix is allowed", () => {
  assert.deepEqual(pin(), []);
});

test("assessment pin: a changed substrate fails the substrate digest", () => {
  const f = pin({}, { substrate: Buffer.from("edited\n") });
  assert.equal(f.length, 1);
  assert.match(f[0], /assessed-substrate-digest .* the substrate changed/);
});

test("assessment pin: a missing snapshot marker fails", () => {
  const text = assessmentFixture().replace(/<!-- assessed-binding-snapshot:[^>]*-->\n/, "");
  const f = validateAssessmentPin({ assessmentText: text, substrateBytes: PIN_SUBSTRATE, showAtCommit: pinShow(PIN_BINDING) });
  assert.equal(f.length, 1);
  assert.match(f[0], /assessed-binding-snapshot marker .* missing/);
});

test("assessment pin: a digest that is not the binding's bytes at the pinned commit fails", () => {
  const f = pin({ digest: "b".repeat(64) });
  assert.equal(f.length, 1);
  assert.match(f[0], /sha256\(draft-mcguinness-oauth-mission\.md at a{12}\) .* != pinned b{16}/);
});

test("assessment pin: the pin is checked against the pinned source, not the current binding", () => {
  // showAtCommit serves the snapshot bytes; nothing here reads a working-tree
  // binding, so a later binding edit cannot fail or satisfy the pin.
  const edited = Buffer.concat([PIN_BINDING, Buffer.from("\n## Later Section {#later}\n")]);
  const f = pin({}, { show: pinShow(edited) });
  assert.equal(f.length, 1);
  assert.match(f[0], /!= pinned/);
});

test("assessment pin: an unresolvable commit fails", () => {
  const f = pin({}, { show: () => null });
  assert.equal(f.length, 1);
  assert.match(f[0], /not resolvable at a{12}/);
});

test("assessment pin: prose that does not state the pinned commit and digest fails", () => {
  const f = pin({ prose: false });
  assert.equal(f.length, 1);
  assert.match(f[0], /must state the pinned snapshot commit/);
});

test("assessment pin: a cited title absent at the pinned commit fails, a fenced '#' line is no heading", () => {
  const f = pin({ cite: 'Section "Not A Heading"' });
  assert.equal(f.length, 1);
  assert.match(f[0], /cites Section "Not A Heading" of the OAuth binding, which has no such section/);
});

test("assessment pin: a missing snapshot reference fails", () => {
  const f = pin({ snapshotRef: false });
  assert.equal(f.length, 1);
  assert.match(f[0], /front matter has no OAUTH-BINDING-SNAPSHOT reference/);
});

test("assessment pin: a snapshot reference redirected to the moving editor's copy fails", () => {
  const f = pin({ target: EDITORS_COPY });
  assert.equal(f.length, 2);
  assert.match(f[0], /is the moving editor's copy, not the pinned snapshot/);
  assert.match(f[1], /carries no full 40-hex commit/);
});

test("assessment pin: a snapshot reference on a branch name fails", () => {
  const f = pin({ target: "https://github.com/mcguinness/mission-bound-authorization/blob/main/draft-mcguinness-oauth-mission.md" });
  assert.equal(f.length, 1);
  assert.match(f[0], /carries no full 40-hex commit/);
});

test("assessment pin: a snapshot reference at another commit fails", () => {
  const other = "c".repeat(40);
  const f = pin({ target: PIN_TARGET.replace(PIN_COMMIT, other) });
  assert.equal(f.length, 2);
  assert.match(f[0], /does not name the pinned commit a{12}/);
  assert.match(f[1], /names commit c{12}, not the pinned a{12}/);
});

test("assessment pin: a branch URL that only mentions the pinned commit fails", () => {
  const f = pin({ target: `https://github.com/mcguinness/mission-bound-authorization/blob/main/draft-mcguinness-oauth-mission.md?at=${PIN_COMMIT}` });
  assert.equal(f.length, 1);
  assert.match(f[0], /is not the binding file at the pinned commit/);
});

test("assessment pin: a snapshot reference whose refcontent names another commit fails", () => {
  const f = pin({ refcontent: `Editor's Draft at commit ${"b".repeat(40)}` });
  assert.equal(f.length, 1);
  assert.match(f[0], /names commit b{12}, not the pinned a{12}/);
});

test("assessment pin: a citation of the ordinary binding reference inside the appendix fails", () => {
  const f = pin({ citeKey: "I-D.draft-mcguinness-oauth-mission" });
  assert.equal(f.length, 1);
  assert.match(f[0], /cites \{\{I-D\.draft-mcguinness-oauth-mission\}\}, the moving Editor's Draft/);
});

test("assessment pin: helpers read wrapped Section lists, front-matter entries and canonical targets", () => {
  assert.deepEqual(
    citedBindingTitles('({{OAUTH-BINDING-SNAPSHOT}},\n Sections "A B" and\n "C") and {{OAUTH-BINDING-SNAPSHOT-2}}, Section "D"'),
    ["A B", "C"],
  );
  assert.deepEqual(citedBindingTitles('{{I-D.draft-mcguinness-oauth-mission}}, Section "E"', "I-D.draft-mcguinness-oauth-mission"), ["E"]);
  assert.deepEqual([...headingTitles("# One {#one}\n## Two\n```\n# Three\n```\n")], ["One", "Two"]);
  assert.match(frontMatterReference(assessmentFixture(), "OAUTH-BINDING-SNAPSHOT"), /target: https:\/\/github\.com\//);
  assert.equal(frontMatterReference(assessmentFixture({ snapshotRef: false }), "OAUTH-BINDING-SNAPSHOT"), null);
  assert.deepEqual(snapshotTargetFindings(PIN_TARGET, PIN_COMMIT), []);
});

test("assessment pin: the real repository's Mapping Assessment is pinned and its citations resolve at the snapshot", () => {
  const findings = validateAssessmentPin({
    assessmentText: fs.readFileSync(path.join(REPO_ROOT, ASSESSMENT_FILE), "utf8"),
    substrateBytes: fs.readFileSync(path.join(REPO_ROOT, ASSESSED_SUBSTRATE_FILE)),
    showAtCommit: (commit, file) => {
      try {
        return execFileSync("git", ["show", `${commit}:${file}`], { cwd: REPO_ROOT, maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
      } catch {
        return null;
      }
    },
  });
  assert.deepEqual(findings, []);
});

test("the minimum OAuth contract can be adopted independently", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "family-manifest.json"), "utf8"));
  const base = manifest.drafts.find(d => d.slug === "draft-mcguinness-oauth-mission-base");
  assert.ok(base);
  assert.deepEqual(base.normative_references, []);
  assert.deepEqual(base.adoption_requires, []);
  const draft = fs.readFileSync(path.join(REPO_ROOT, base.file), "utf8");
  const normative = draft.split("\nnormative:\n")[1].split("\ninformative:\n")[0];
  assert.doesNotMatch(normative, /draft-mcguinness-/);
  const body = draft.split("--- middle")[1].split("--- back")[0];
  // A reader can follow an example or the registration history without
  // adopting that companion. Every such reference must be informative.
  const informative = draft.split("\ninformative:\n")[1].split("--- abstract")[0];
  for (const [, ref] of body.matchAll(/\{\{(I-D\.draft-mcguinness-[a-z0-9-]+)\}\}/g)) {
    assert.ok(informative.includes("  " + ref + ":"), ref);
  }
  for (const row of Array.from({ length: 9 }, (_, i) => "| R" + (i + 1) + " |")) {
    assert.ok(draft.includes(row), "Missing bounded work mapping for " + row);
  }
});

const BOUNDED_WORK = path.join(REPO_ROOT, "src/demo/test/bounded-work");
const BOUNDED_WORK_SHARED = ["jose", "hono", "@hono/node-server", "./transport.js"];
function boundedWorkImports(files, allowed) {
  for (const file of files) {
    const source = fs.readFileSync(path.join(BOUNDED_WORK, file), "utf8");
    for (const [, specifier] of source.matchAll(/(?:from\s+|import\s*\(\s*|require\s*\(\s*|import\s+)["']([^"']+)["']/g)) {
      assert.ok(specifier.startsWith("node:") || allowed.includes(specifier), file + " imports " + specifier);
    }
  }
}
const boundedWorkFiles = test => fs.readdirSync(BOUNDED_WORK).filter(f => f.endsWith(".ts") && f.endsWith(".test.ts") === test);

// Every module that is not a test, the client included, imports only the
// shared set: no fixture party imports another, or any reference code.
test("the payment resource and approval authority share transport only", () => {
  const servers = boundedWorkFiles(false);
  for (const file of ["resource.ts", "authority.ts", "transport.ts", "client.ts", "proxy.ts", "auditor.ts"]) assert.ok(servers.includes(file), file);
  boundedWorkImports(servers, BOUNDED_WORK_SHARED);
});

// The tests also import the fixture's client, proxy and auditor modules,
// which the test above holds to the shared set.
test("the independent bounded-work client imports only the servers it starts and the shared transport", () => {
  const clients = boundedWorkFiles(true);
  assert.ok(clients.includes("independent.test.ts"));
  boundedWorkImports(clients, [...BOUNDED_WORK_SHARED, "vitest", "./authority.js", "./resource.js", "./client.js", "./proxy.js", "./auditor.js"]);
});
