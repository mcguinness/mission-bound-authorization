import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import {
  approvalContextCommitment,
  approvalContextManifest,
  authorityHash,
  entryWithinCeiling,
  intentHash,
  type JsonValue,
  submissionEvidenceCommitment,
} from "@mission/core";
import { DERIVATION_POLICY, MISSION_MAX_STALE_SECONDS } from "@mission/demo-data";
import { generateKeyPair } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import {
  type ApprovalBasisDirect,
  assertDirectBasisConsistent,
  DirectBasisMismatchError,
  type DirectBasisRecord,
  directBasisMembers,
  deriveAuthoritySet,
  GateError,
  IntentError,
  isSubsetSet,
  LifecycleConflictError,
  MISSION_ID_ENTROPY_BYTES,
  MissionKernel,
  type MissionRecord,
  newMissionId,
  validateAuthorityProposal,
  validateMissionIntent,
  validateMissionIntentSubmission,
} from "../src/index.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { EARLIER_EXPIRES_AT, FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const ISS = "https://as.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;

const intent = (over: Record<string, unknown> = {}) =>
  JSON.stringify({
    goal: "Pay Acme invoices for Q3",
    target_resources: [RESOURCE],
    expires_at: FIXTURE_EXPIRES_AT,
    ...over,
  });

let kernel: MissionKernel;
beforeAll(async () => {
  const { privateKey } = await generateKeyPair("ES256");
  kernel = new MissionKernel({
    issuer: ISS,
    policy: DERIVATION_POLICY as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["ap-agent"], ["bob"]),
    statusKey: privateKey,
    statusKid: "as-status",
  });
});

const approve = (raw: string, n: number) =>
  kernel.approve({
    intent: validateMissionIntent(raw),
    subject: { iss: ISS, sub: "alice" },
    approver: { iss: ISS, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-${n}`,
  });

describe("intent validation (@spec mission#submission-via-par)", () => {
  it("rejects unknown top-level members (closed top level)", () => {
    expect(() => validateMissionIntent(intent({ authority_hash: "sneaky" }))).toThrow(IntentError);
  });
  it("rejects duplicate member names", () => {
    expect(() => validateMissionIntent('{"goal":"x","goal":"y"}')).toThrow(/duplicate/);
  });
  it("rejects missing required members and bad expires_at", () => {
    expect(() => validateMissionIntent('{"goal":"x"}')).toThrow(IntentError);
    expect(() => validateMissionIntent(intent({ expires_at: "not-a-date" }))).toThrow(IntentError);
  });
  it("rejects requested_derivation_limit below 1", () => {
    expect(() => validateMissionIntent(intent({ requested_derivation_limit: 0 }))).toThrow(
      /requested_derivation_limit/,
    );
  });
  it("accepts well-formed goal_lang, refuses malformed with invalid_request, and commits it in intent_hash (@spec mission#mission-intent)", () => {
    const wellFormed = [
      "en",
      "en-US",
      "zh-Hant-TW",
      "de-419",
      "x-private",
      "i-klingon", // grandfathered irregular
      "art-lojban", // grandfathered regular
      "sl-rozaj-biske", // two variants
      "en-Latn-US-variant-a-extended-x-private", // 39 chars: valid past RFC 5646 4.4.1's 35-char support floor
    ];
    for (const ok of wellFormed) {
      expect(validateMissionIntent(intent({ goal_lang: ok })).goal_lang).toBe(ok);
    }
    const malformed = [
      "", // empty
      "english language", // not a tag
      "-en", // leading separator
      "en--US", // empty subtag
      "a1", // digit in primary language
      "en-", // trailing separator
      "e", // one-char primary that is not a singleton form
      "x", // private use requires at least one following subtag
      "i-foo", // i-* is not a general form; only fixed grandfathered tags
      "de-419-DE", // two region subtags
      "en-a", // extension singleton without content
      "en-x", // private-use singleton without content
      "ar-a-aaa-b-bbb-a-ccc", // repeated extension singleton
      "de-DE-1901-1901", // repeated variant
      7, // not a string
    ];
    for (const bad of malformed) {
      let thrown: unknown;
      try {
        validateMissionIntent(intent({ goal_lang: bad }));
      } catch (e) {
        thrown = e;
      }
      expect(thrown, JSON.stringify(bad)).toBeInstanceOf(IntentError);
      // The registered refusal the conformance row claims, not just any throw.
      expect((thrown as IntentError).code, JSON.stringify(bad)).toBe("invalid_request");
      expect((thrown as IntentError).message).toMatch(/goal_lang/);
    }
    // Committed like every Intent member: two Intents differing only in
    // goal_lang commit to different intent hashes.
    const a = approve(intent({ goal_lang: "en" }), 534001);
    const b = approve(intent({ goal_lang: "de" }), 534002);
    expect(a.intent_hash).not.toBe(b.intent_hash);
  });
  it("refuses a malformed goal_lang at the Submission-envelope intake with invalid_request (@spec mission#submission-via-par)", () => {
    let thrown: unknown;
    try {
      validateMissionIntentSubmission(
        JSON.stringify({ intent: JSON.parse(intent({ goal_lang: "de-419-DE" })) }),
      );
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(IntentError);
    expect((thrown as IntentError).code).toBe("invalid_request");
  });
  it("rejects proposed_authority resources outside the Intent's target_resources", () => {
    expect(() =>
      validateAuthorityProposal(
        JSON.stringify([
          { type: "mission_resource_access", resource: "https://other.example", actions: ["x"] },
        ]),
        [RESOURCE],
      ),
    ).toThrow(/not among Intent target_resources/);
  });

  // @spec mission#other-types, I-D.draft-zehavi-oauth-rar-metadata: a
  // proposal entry whose type is not one this AS advertises via the
  // authorization_details_types_metadata_endpoint MUST be refused.
  it("refuses a proposed_authority entry of an unadvertised type with invalid_authorization_details", () => {
    try {
      validateAuthorityProposal(
        JSON.stringify([{ type: "payment_initiation", resource: RESOURCE, actions: ["x"] }]),
        [RESOURCE],
      );
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(IntentError);
      expect((e as IntentError).code).toBe("invalid_authorization_details");
      expect((e as IntentError).message).toMatch(/unsupported authorization details type/);
    }
  });

  // @spec mission#other-types, I-D.draft-zehavi-oauth-rar-metadata: a
  // same-type entry that fails its published JSON Schema MUST be refused too
  // (never silently carried into derivation with a malformed constraint).
  it("refuses a same-type proposed_authority entry that fails its published schema", () => {
    const badVendors = JSON.stringify([
      {
        type: "mission_resource_access",
        resource: RESOURCE,
        actions: ["payments:invoice.read"],
        constraints: { vendors: "acme" },
      },
    ]);
    try {
      validateAuthorityProposal(badVendors, [RESOURCE]);
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(IntentError);
      expect((e as IntentError).code).toBe("invalid_authorization_details");
      expect((e as IntentError).message).toMatch(/fails its published schema/);
    }

    const badMaxAmount = JSON.stringify([
      {
        type: "mission_resource_access",
        resource: RESOURCE,
        actions: ["payments:invoice.read"],
        constraints: { max_amount: 100 },
      },
    ]);
    expect(() => validateAuthorityProposal(badMaxAmount, [RESOURCE])).toThrow(
      /fails its published schema/,
    );
  });

  // Regression: a schema-conformant proposal (the shape the published schema
  // and this check both accept) still validates and derives unchanged.
  it("still accepts a schema-conformant proposed_authority entry", () => {
    const proposal = validateAuthorityProposal(
      JSON.stringify([
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read"],
          constraints: { max_amount: { amount: "10.00", currency: "USD" }, vendors: ["acme"] },
        },
      ]),
      [RESOURCE],
    );
    const validated = validateMissionIntent(intent());
    const derived = deriveAuthoritySet(validated, DERIVATION_POLICY as never, proposal);
    expect(derived[0]?.constraints?.vendors).toEqual(["acme"]);
  });
});

describe("derivation (@spec mission#authorization-derivation)", () => {
  it("compromised shaper: an over-broad proposal never widens past the ceiling", () => {
    const broad = validateMissionIntent(intent());
    const proposal = validateAuthorityProposal(
      JSON.stringify([
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:payment.execute", "payments:vendor.delete", "payments:invoice.read"],
          constraints: {
            max_amount: { amount: "999999.00", currency: "USD" },
            vendors: ["acme", "globex", "evilcorp"],
          },
        },
      ]),
      [RESOURCE],
    );
    const derived = deriveAuthoritySet(broad, DERIVATION_POLICY as never, proposal);
    expect(isSubsetSet(derived, DERIVATION_POLICY.ceiling as never)).toBe(true);
    // @spec mission#authorization-derivation (#743) — the payments ceiling is
    // now two entries (money-bearing / read-only), so this single mixed
    // proposal derives two fragments, one per matching ceiling entry;
    // selected by action, not `derived[0]`.
    for (const fragment of derived) {
      expect(fragment.actions).not.toContain("payments:vendor.delete");
    }
    const readFragment = derived.find((e) => e.actions.includes("payments:invoice.read"));
    expect(readFragment?.constraints?.vendors).toEqual(["acme"]);
    const payFragment = derived.find((e) => e.actions.includes("payments:payment.execute"));
    expect(payFragment?.constraints?.max_amount?.amount).toBe("500.00");
    expect(payFragment?.constraints?.vendors).toEqual(["acme"]);
  });

  it("refuses an Intent yielding no authority with invalid_authorization_details", () => {
    const bad = validateMissionIntent(intent());
    const proposal = validateAuthorityProposal(
      JSON.stringify([
        { type: "mission_resource_access", resource: RESOURCE, actions: ["not:allowed"] },
      ]),
      [RESOURCE],
    );
    try {
      deriveAuthoritySet(bad, DERIVATION_POLICY as never, proposal);
      expect.unreachable();
    } catch (e) {
      expect((e as IntentError).code).toBe("invalid_authorization_details");
    }
  });

  // @spec mission#error-mapping — configured-mapping mode (no `authorization_details`
  // proposal submitted): a well-formed Intent the AS's own policy derives nothing
  // for is `access_denied`, never `invalid_authorization_details`, because no
  // proposal was ever submitted to be invalid.
  it("refuses a no-proposal Intent yielding no authority with access_denied", () => {
    const noMapping = validateMissionIntent(
      intent({ target_resources: ["https://unmapped.example.com"] }),
    );
    try {
      deriveAuthoritySet(noMapping, DERIVATION_POLICY as never, undefined);
      expect.unreachable();
    } catch (e) {
      expect((e as IntentError).code).toBe("access_denied");
    }
  });

  // @spec mission#authorization-derivation (#743, review #745 P2) —
  // configured-mapping mode (no submitted proposal) must not cross-multiply
  // overlapping same-resource ceiling entries. Two entries sharing an action
  // (`payments:invoice.list`) with partially-overlapping vendor sets: a naive
  // fan-out (every mapped candidate x every same-resource ceiling entry — the
  // shape submitted-proposal mode correctly uses, since a submitted proposal
  // MAY legitimately span several ceiling partitions) would ALSO pair each
  // candidate against its SIBLING here, since `intersect`'s action filter
  // yields a non-empty `invoice.list`-only fragment for the cross-pairing.
  // That produces FOUR entries — two real, two synthetic cross-fragments
  // neither mapped ceiling entry ever specified — not the two the mapping
  // actually selected. Configured-mapping self-intersects each mapped
  // candidate once instead, so the mapped entries come back unchanged.
  it("configured-mapping mode does not cross-multiply overlapping same-resource ceiling entries", () => {
    const overlapping = {
      policy_version: "t",
      ceiling: [
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read", "payments:invoice.list"],
          constraints: { vendors: ["acme", "globex"] },
        },
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.list", "payments:vendor.read"],
          constraints: { vendors: ["globex", "initech"] },
        },
      ],
    };
    const mapped = validateMissionIntent(intent());
    const derived = deriveAuthoritySet(mapped, overlapping as never, undefined);
    expect(derived).toHaveLength(2);
    const first = derived.find((e) => e.actions.includes("payments:invoice.read"));
    const second = derived.find((e) => e.actions.includes("payments:vendor.read"));
    expect(first?.actions).toEqual(["payments:invoice.read", "payments:invoice.list"]);
    expect(first?.constraints?.vendors).toEqual(["acme", "globex"]);
    expect(second?.actions).toEqual(["payments:invoice.list", "payments:vendor.read"]);
    expect(second?.constraints?.vendors).toEqual(["globex", "initech"]);
  });

  // @spec mission#common-constraints, review #745 P2 — the self-intersect
  // fallback (`[proposal]`) still runs a mapped candidate through `intersect`,
  // which fails closed on a Common Constraint registered after this implementation
  // (@spec mission#authorization-derivation). A ceiling entry carrying one
  // must still refuse in configured-mapping mode, not silently pass through
  // now that it is paired against itself instead of its siblings.
  it("configured-mapping mode still fails closed on a Common Constraint registered after this implementation", () => {
    const withUnimplemented = {
      policy_version: "t",
      ceiling: [
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read"],
          constraints: { x_registered_later: "v1" },
        },
      ],
    };
    const mapped = validateMissionIntent(intent());
    expect(() => deriveAuthoritySet(mapped, withUnimplemented as never, undefined)).toThrow(IntentError);
    expect(() => deriveAuthoritySet(mapped, withUnimplemented as never, undefined)).toThrow(/x_registered_later/);
  });

  // @spec mission#authorization-derivation (#743, review #745 P2) — the P2
  // fix does not touch submitted-proposal mode: `hasProposal` gates it. Full
  // fan-out across every same-resource ceiling entry, needed when one
  // proposal legitimately spans several policy partitions, is already proven
  // by "compromised shaper" above (one mixed proposal derives two fragments,
  // one per matching ceiling entry) and by template.ts's double intersection
  // (deriveAuthoritySet's own `derived` output replays as the PROPOSAL
  // argument for the template-ceiling re-derivation, which is therefore
  // always in submitted-proposal mode).
  it("submitted-proposal mode still fans a single proposal across every matching ceiling entry (unaffected by the P2 fix)", () => {
    const overlapping = {
      policy_version: "t",
      ceiling: [
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read"],
          constraints: { vendors: ["acme"] },
        },
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:payment.execute"],
          constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
        },
      ],
    };
    const validated = validateMissionIntent(intent());
    const proposal = validateAuthorityProposal(
      JSON.stringify([
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read", "payments:payment.execute"],
          constraints: { vendors: ["acme"] },
        },
      ]),
      [RESOURCE],
    );
    const derived = deriveAuthoritySet(validated, overlapping as never, proposal);
    expect(derived).toHaveLength(2);
    expect(derived.some((e) => e.actions.includes("payments:invoice.read"))).toBe(true);
    expect(derived.some((e) => e.actions.includes("payments:payment.execute"))).toBe(true);
  });
});

describe("purpose never widens derivation (@spec mission#mission-intent, #1102, D397)", () => {
  // This implementation consults `purpose` nowhere in derivation, so Intents
  // that differ only in it derive identical results. The equality is this
  // implementation's: a configured purpose lookup, which the specification
  // permits, could select different candidates, each still bounded by the
  // ceiling. What holds for every implementation is the bound.
  const PURPOSES = [undefined, "https://purpose.example/payables-close", "https://purpose.example/expedite-all"];
  const OTHER = "https://unmapped.example.com";
  const withPurpose = (purpose: string | undefined, over: Record<string, unknown> = {}) =>
    validateMissionIntent(intent({ ...over, ...(purpose !== undefined ? { purpose } : {}) }));
  const proposalOf = (entries: unknown[], targets = [RESOURCE]) => validateAuthorityProposal(JSON.stringify(entries), targets);

  it("a submitted proposal derives the same ceiling-bounded set whatever the purpose, an over-broad proposal included", () => {
    const withinCeiling = proposalOf([
      { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
    ]);
    const overBroad = proposalOf([
      {
        type: "mission_resource_access",
        resource: RESOURCE,
        actions: ["payments:payment.execute", "payments:vendor.delete", "payments:invoice.read"],
        constraints: { max_amount: { amount: "999999.00", currency: "USD" }, vendors: ["acme", "globex", "evilcorp"] },
      },
    ]);
    for (const proposal of [withinCeiling, overBroad]) {
      const derived = PURPOSES.map((p) => kernel.derive(withPurpose(p), proposal));
      for (const d of derived) expect(d).toEqual(derived[0]);
      // Bounded by the ceiling as the kernel compares it: a derived entry's
      // assembled contract reference set aside (#249, D553).
      expect((derived[0] ?? []).every((e) => entryWithinCeiling(e, DERIVATION_POLICY.ceiling as never))).toBe(true);
    }
  });

  it("the resource-keyed configured mapping derives the same ceiling-bounded set whatever the purpose", () => {
    const derived = PURPOSES.map((p) => kernel.derive(withPurpose(p)));
    for (const d of derived) expect(d).toEqual(derived[0]);
    expect(derived[0]?.length).toBeGreaterThan(0);
    // Bounded by the ceiling as the kernel compares it (#249, D553).
    expect((derived[0] ?? []).every((e) => entryWithinCeiling(e, DERIVATION_POLICY.ceiling as never))).toBe(true);
  });

  it("an input that derives no authority is refused the same way whatever the purpose: invalid_authorization_details for a submitted proposal, access_denied for the configured mapping", () => {
    const outsideCeiling = proposalOf([{ type: "mission_resource_access", resource: OTHER, actions: ["payments:invoice.read"] }], [RESOURCE, OTHER]);
    for (const p of PURPOSES) {
      const submitted = refuse(() => kernel.derive(withPurpose(p, { target_resources: [RESOURCE, OTHER] }), outsideCeiling));
      expect((submitted as IntentError).code, String(p)).toBe("invalid_authorization_details");
      const mapped = refuse(() => kernel.derive(withPurpose(p, { target_resources: [OTHER] })));
      expect((mapped as IntentError).code, String(p)).toBe("access_denied");
    }
  });
});

describe("approval event and record (@spec mission#integrity-anchors)", () => {
  it("creates an active record with both anchors and is idempotent by approval_event_id", () => {
    const record = approve(intent(), 1);
    expect(record.state).toBe("active");
    expect(record.intent_hash).toMatch(/^sha-256:/);
    expect(record.authority_hash).toMatch(/^sha-256:/);
    expect(record.id).toMatch(/^msn_/);
    const again = approve(intent(), 1);
    expect(again.id).toBe(record.id);
  });
});

describe("mission record expiry ceiling (@spec mission#mission-record)", () => {
  it("commits an effective expires_at never later than the Intent's requested ceiling", () => {
    const raw = intent({ expires_at: EARLIER_EXPIRES_AT });
    const requested = validateMissionIntent(raw);
    const record = approve(raw, 200);
    expect(Date.parse(record.expires_at)).toBeLessThanOrEqual(Date.parse(requested.expires_at));
  });

  /** A kernel whose deployment ceiling and clock are both injected. */
  const ceilingKernel = async (maxMissionLifetimeS: number | null, clock: () => Date) => {
    const { privateKey } = await generateKeyPair("ES256");
    return new MissionKernel({
      issuer: ISS,
      policy: { ...DERIVATION_POLICY, max_mission_lifetime_s: maxMissionLifetimeS } as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["ap-agent"], ["bob"]),
      statusKey: privateKey,
      statusKid: "as-status",
      now: clock,
    });
  };

  const CREATED = "2026-07-01T00:00:00Z";

  it("a deployment ceiling shorter than the request narrows the committed expires_at", async () => {
    const k = await ceilingKernel(3600, () => new Date(CREATED));
    const record = k.approve({
      intent: k.validateIntent(intent({ expires_at: FIXTURE_EXPIRES_AT })),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-ceiling-short",
    });
    // Shortening is measured from the COMMITTED created_at, not a second read.
    expect(record.created_at).toBe("2026-07-01T00:00:00.000Z");
    expect(record.expires_at).toBe("2026-07-01T01:00:00.000Z");
    expect(Date.parse(record.expires_at)).toBeLessThan(Date.parse(FIXTURE_EXPIRES_AT));
  });

  it("a request narrower than the deployment ceiling keeps the requested value verbatim", async () => {
    const k = await ceilingKernel(86_400, () => new Date(CREATED));
    const record = k.approve({
      intent: k.validateIntent(intent({ expires_at: "2026-07-01T00:30:00Z" })),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-ceiling-wide",
    });
    // The winning bound's string is returned VERBATIM, never re-serialized.
    expect(record.expires_at).toBe("2026-07-01T00:30:00Z");
  });

  it("no deployment ceiling leaves the requested value unchanged", async () => {
    const k = await ceilingKernel(null, () => new Date(CREATED));
    const record = k.approve({
      intent: k.validateIntent(intent({ expires_at: FIXTURE_EXPIRES_AT })),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-ceiling-none",
    });
    expect(record.expires_at).toBe(FIXTURE_EXPIRES_AT);
  });

  it("insertRecord refuses a record whose expires_at is later than intent.expires_at", async () => {
    const k = await ceilingKernel(null, () => new Date(CREATED));
    const record = k.approve({
      intent: k.validateIntent(intent({ expires_at: "2026-07-01T01:00:00Z" })),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-funnel-1",
    });
    // The funnel is checked against the record's OWN intent, whatever built it.
    expect(() =>
      k.insertRecord(
        {
          ...record,
          id: newMissionId(),
          approval_event_id: "apev-funnel-2",
          approval_basis: { ...(record.approval_basis as ApprovalBasisDirect), activation: { approval_event_id: "apev-funnel-2" } },
          expires_at: "2026-07-01T02:00:00Z",
        },
        undefined,
        { source: { inherited: k.committedSourceBinding(record.id) }, audiences: "fresh", renewal: { form: "refresh" } },
      ),
    ).toThrow(/later than the requested ceiling/);
  });

  it("insertRecord refuses a derived record whose inherited audiences are not aligned with its Authority Set (@spec mission#transformation-capabilities, #1503 finding 7, D733)", async () => {
    const k = await ceilingKernel(null, () => new Date(CREATED));
    const record = k.approve({
      intent: k.validateIntent(intent({ expires_at: "2026-07-01T01:00:00Z" })),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-audiences-1",
    });
    const derived = {
      ...record,
      id: newMissionId(),
      approval_event_id: "apev-audiences-2",
      approval_basis: { ...(record.approval_basis as ApprovalBasisDirect), activation: { approval_event_id: "apev-audiences-2" } },
    };
    const source = { inherited: k.committedSourceBinding(record.id) };
    expect(() => k.insertRecord(derived, undefined, { source, audiences: { inherited: [] }, renewal: { form: "refresh" } })).toThrow(
      /inherited audiences are not aligned with its Authority Set/,
    );
    expect(() => k.insertRecord(derived, undefined, { source } as never)).toThrow(
      /inherited audiences are not aligned with its Authority Set/,
    );
    expect(k.get(derived.id)).toBeUndefined();
  });

  it("insertRecord refuses a record whose expires_at is not later than created_at", async () => {
    const k = await ceilingKernel(null, () => new Date(CREATED));
    const record = k.approve({
      intent: k.validateIntent(intent({ expires_at: "2026-07-01T01:00:00Z" })),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-atomic-1",
    });
    // @spec mission#approval-event — the atomic creation-time check: a ceiling
    // that passes while the approval pends creates no Mission.
    const e = refuse(() =>
      k.insertRecord(
        {
        ...record,
        id: newMissionId(),
        approval_event_id: "apev-atomic-2",
        approval_basis: { ...(record.approval_basis as ApprovalBasisDirect), activation: { approval_event_id: "apev-atomic-2" } },
        created_at: "2026-07-01T01:00:00Z",
        },
        undefined,
        { source: { inherited: k.committedSourceBinding(record.id) }, audiences: "fresh", renewal: { form: "refresh" } },
      ),
    );
    expect(e).toBeInstanceOf(IntentError);
    expect((e as IntentError).code).toBe("invalid_request");
    expect((e as IntentError).message).toMatch(/not later than the creation instant/);
  });

  it("intake refuses an already-past requested expires_at with invalid_request", async () => {
    const k = await ceilingKernel(null, () => new Date(CREATED));
    const e = refuse(() => k.validateIntent(intent({ expires_at: "2026-06-30T23:59:59Z" })));
    expect(e).toBeInstanceOf(IntentError);
    expect((e as IntentError).code).toBe("invalid_request");
    expect((e as IntentError).message).toMatch(/already past/);
    // An unparseable value is the same refusal, not a different one.
    expect((refuse(() => k.validateIntent(intent({ expires_at: "not-a-date" }))) as IntentError).code).toBe(
      "invalid_request",
    );
  });

  it("the Submission envelope carries the same already-past refusal", async () => {
    const k = await ceilingKernel(null, () => new Date(CREATED));
    const e = refuse(() =>
      k.validateSubmission(
        JSON.stringify({ intent: JSON.parse(intent({ expires_at: "2026-06-30T23:59:59Z" })) }),
      ),
    );
    expect(e).toBeInstanceOf(IntentError);
    expect((e as IntentError).code).toBe("invalid_request");
  });
});

/** Run `fn` and return whatever it threw (an assertion helper, so the thrown
 *  value's code and message are both inspectable). */
function refuse(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  throw new Error("expected a refusal");
}

describe("approval basis (@spec mission#record-principal-members)", () => {
  it("records a direct basis, round-tripped through the store, with approver == consent_principal == activation_actor", () => {
    const record = approve(intent(), 100);
    const stored = kernel.get(record.id);
    expect(stored?.approval_basis).toEqual({
      type: "direct",
      consent_principal: { iss: ISS, sub: "bob" },
      activation: { approval_event_id: "apev-100" },
      activation_actor: { iss: ISS, sub: "bob" },
      root_commitment: record.authority_hash,
    });
    // activation names the stored record's own approval_event_id, read from
    // the record rather than from the identifier the approval was given.
    expect(stored?.approval_basis.activation).toEqual({ approval_event_id: stored?.approval_event_id });
    // The Approver IS approval_basis.consent_principal (D48/O-38 convergence):
    // the store keeps it once, in the NOT NULL approver_* columns, and every
    // read carries it as the record's `approver` (@spec approval-ceremony#record, #2095).
    expect(stored?.approver).toEqual(stored?.approval_basis.consent_principal);
    expect(
      kernel.db.prepare("SELECT approver_iss AS iss, approver_sub AS sub FROM missions WHERE id = ?").get(record.id),
    ).toEqual(stored?.approval_basis.consent_principal);
    // Not folded into either integrity anchor: recomputing both from `intent`
    // and `authority_set` alone still matches, so approval_basis carries no
    // weight in the digests (the lock's hashing decision, made checkable).
    expect(record.intent_hash).toBe(intentHash(ISS, record.intent as never));
    expect(record.authority_hash).toBe(authorityHash(ISS, record.authority_set as never));
  });

  // @spec mission#record-principal-members (#1912, D1047): for `direct`,
  // activation, activation_actor and root_commitment are OPTIONAL, each with
  // an implied value; a present one MUST match it, and the implied values
  // are semantic defaults a reader never inserts before hashing or committing.
  const BOB = { iss: ISS, sub: "bob" };
  // The record omits authority_hash (#1917, D1061): root_commitment's
  // implied value is the anchor over `authority_set`, read through
  // resolvedAnchors.
  const HAND_SET = [{ type: "payment_initiation", resource: RESOURCE, actions: ["read"] }] as never as MissionRecord["authority_set"];
  const HAND_AUTHORITY_HASH = authorityHash(ISS, HAND_SET as never);
  const handBuiltDirect = (basis: Partial<ApprovalBasisDirect> = {}): DirectBasisRecord => ({
    approval_basis: { type: "direct", consent_principal: BOB, ...basis },
    approval_event_id: "apev-hand-1912",
    issuer: ISS,
    intent: validateMissionIntent(intent()),
    authority_set: HAND_SET,
  });

  it("reads the implied activation, activation_actor and root_commitment of a direct basis that omits them", () => {
    const record = handBuiltDirect();
    const members = directBasisMembers(record);
    expect(members.activation).toEqual({ approval_event_id: record.approval_event_id });
    expect(record.approval_event_id).toBe("apev-hand-1912");
    expect(members.activation_actor).toEqual(record.approval_basis.consent_principal);
    expect(members.root_commitment).toBe(HAND_AUTHORITY_HASH);
    // Reading inserts nothing: the basis still omits all three.
    expect(record.approval_basis).toStrictEqual({ type: "direct", consent_principal: BOB });
    // The implied values are exactly what kernel.approve() records explicitly.
    const emitted = kernel.get(approve(intent(), 103).id) as MissionRecord;
    const { activation, activation_actor, root_commitment, ...omitting } =
      emitted.approval_basis as ApprovalBasisDirect;
    expect(directBasisMembers({ ...emitted, approval_basis: omitting })).toEqual({
      activation,
      activation_actor,
      root_commitment,
    });
    expect(directBasisMembers(emitted)).toEqual({ activation, activation_actor, root_commitment });
  });

  it("refuses a direct basis whose present activation, activation_actor or root_commitment differs from its implied value", () => {
    const refusedMember = (basis: Partial<ApprovalBasisDirect>) => {
      const e = refuse(() => assertDirectBasisConsistent(handBuiltDirect(basis)));
      expect(e).toBeInstanceOf(DirectBasisMismatchError);
      return (e as DirectBasisMismatchError).member;
    };
    // An activation naming another approval event than the record's own.
    expect(refusedMember({ activation: { approval_event_id: "apev-other" } })).toBe("activation");
    // An activation_actor that is not consent_principal (here the Subject).
    expect(refusedMember({ activation_actor: { iss: ISS, sub: "alice" } })).toBe("activation_actor");
    expect(refusedMember({ activation_actor: { iss: "https://other.test", sub: "bob" } })).toBe("activation_actor");
    // A root_commitment that is not the record's authority_hash.
    expect(refusedMember({ root_commitment: "sha-256:not-the-authority-hash" })).toBe("root_commitment");
    // The other two members at their implied values do not mask a mismatch.
    expect(
      refusedMember({
        activation: { approval_event_id: "apev-hand-1912" },
        activation_actor: BOB,
        root_commitment: "sha-256:not-the-authority-hash",
      }),
    ).toBe("root_commitment");
  });

  it("accepts a direct basis that carries the three members at their implied values, or omits any of them", () => {
    // kernel.approve() records all three, each at its implied value.
    const emitted = kernel.get(approve(intent(), 104).id) as MissionRecord;
    expect(() => assertDirectBasisConsistent(emitted)).not.toThrow();
    expect(() => assertDirectBasisConsistent(handBuiltDirect())).not.toThrow();
    const full = {
      activation: { approval_event_id: "apev-hand-1912" },
      activation_actor: { iss: ISS, sub: "bob" },
      root_commitment: HAND_AUTHORITY_HASH,
    };
    expect(() => assertDirectBasisConsistent(handBuiltDirect(full))).not.toThrow();
    for (const omitted of ["activation", "activation_actor", "root_commitment"] as const) {
      const { [omitted]: _dropped, ...rest } = full;
      expect(() => assertDirectBasisConsistent(handBuiltDirect(rest)), omitted).not.toThrow();
    }
  });

  it("commits a direct basis that omits them exactly as recorded: neither the store nor the Approval Context Manifest input inserts an implied member", () => {
    const record = approve(intent(), 105);
    const { activation: _a, activation_actor: _b, root_commitment: _c, ...omitting } =
      record.approval_basis as ApprovalBasisDirect;
    const minimal: MissionRecord = {
      ...record,
      id: newMissionId(),
      approval_event_id: "apev-105-minimal",
      approval_basis: omitting,
    };
    kernel.insertRecord(minimal, undefined, {
      source: { inherited: kernel.committedSourceBinding(record.id) },
      audiences: "fresh", renewal: { form: "refresh" },
    });
    // The store keeps the basis as committed.
    const stored = kernel.get(minimal.id) as MissionRecord;
    expect(stored.approval_basis).toStrictEqual({ type: "direct", consent_principal: BOB });
    // The manifest input and the manifest copy it verbatim.
    const input = kernel.approvalContextInput(stored);
    expect(input.approval_basis).toStrictEqual({ type: "direct", consent_principal: BOB });
    expect(approvalContextManifest(input).approval_basis).toStrictEqual({ type: "direct", consent_principal: BOB });
    // The rule is load-bearing: inserting the implied members would commit a
    // different approval context than the one the record states.
    const filled = { ...input, approval_basis: { ...omitting, ...directBasisMembers(stored) } };
    expect(approvalContextCommitment(ISS, approvalContextManifest(filled))).not.toBe(
      approvalContextCommitment(ISS, approvalContextManifest(input)),
    );
    // Its implied values still read through the helper.
    expect(directBasisMembers(stored).activation).toEqual({ approval_event_id: "apev-105-minimal" });
  });

  it("carries submission_evidence_commitment in the Approval Context Manifest input exactly when the record carries submission_evidence (#1927 item B)", () => {
    const record = kernel.get(approve(intent(), 106).id) as MissionRecord;
    expect(record.submission_evidence).toBeUndefined();
    expect(kernel.approvalContextInput(record)).not.toHaveProperty("submission_evidence_commitment");
    // Approval Governance vector 4's recorded element; mission-core pins
    // submissionEvidenceCommitment to that vector's value for its issuer.
    const element = {
      type: "mission-intent-admission-assertion",
      artifact_hash: "sha-256:EwtVufH4c6btTaI55w-3mDJaNg0miFuC6-T7jXU2-R8",
      verified_at: "2026-11-02T07:59:39Z",
      facts: { admission_issuer: "https://admission.example.com", status: "active" },
    };
    const withEvidence = { ...record, submission_evidence: [element] } as unknown as MissionRecord;
    const input = kernel.approvalContextInput(withEvidence);
    expect(input.submission_evidence_commitment).toBe(submissionEvidenceCommitment(ISS, [element] as unknown as JsonValue[]));
    expect(approvalContextManifest(input).submission_evidence_commitment).toBe(input.submission_evidence_commitment);
  });

  it("keeps the baseline mission claim to exactly {id, issuer}, with no authority_hash/approval_basis (#702)", () => {
    const record = approve(intent(), 101);
    const claim = kernel.missionClaim(kernel.get(record.id) as MissionRecord);
    expect(claim).toEqual({ id: record.id, issuer: ISS });
  });

  it("discloses approval_basis.type as a read-only signal only to a caller holding the disclosure privilege", () => {
    const record = approve(intent(), 102);
    const fresh = kernel.get(record.id) as MissionRecord;
    const privileged = kernel.introspectionProjection(fresh, { disclose: new Set(["provenance"]) });
    expect(privileged.approval_basis).toEqual({ type: "direct" });
    const unprivileged = kernel.introspectionProjection(fresh, { disclose: new Set() });
    expect(unprivileged.approval_basis).toBeUndefined();
  });
});

describe("approved context commitment (@spec mission-substrate#approved-context)", () => {
  it("the approved authority_set and its integrity anchor survive a state transition unchanged, while state and version (the mutable fields) advance", () => {
    const record = approve(intent(), 300);
    const authoritySetSnapshot = structuredClone(record.authority_set); // content snapshot, not a live reference
    const fresh = kernel.transition(record.id, "suspend");
    expect(fresh.authority_set).toEqual(authoritySetSnapshot);
    expect(fresh.authority_hash).toBe(record.authority_hash);
    expect(fresh.state).toBe("suspended");
    expect(fresh.version).toBeGreaterThan(record.version);
  });

  // The Approved Context is the Mission Intent, the recorded authority
  // proposal WHERE ONE WAS SUBMITTED, and the derived Authority Set
  // ({{mission-architecture#oauth-statement}} item 4) -- three components, not
  // one. This exercises a Mission approved WITH a submitted proposal (so all
  // three are present) and snapshots all three components and their three
  // typed anchors (intent_hash, proposal_hash, authority_hash) byte-for-byte
  // across TWO successive lifecycle transitions.
  it("all three Approved Context components (intent, proposal, derived authority_set) and their anchors survive successive state transitions unchanged", () => {
    const proposal = validateAuthorityProposal(
      JSON.stringify([
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read"],
          constraints: { max_amount: { amount: "10.00", currency: "USD" }, vendors: ["acme"] },
        },
      ]),
      [RESOURCE],
    );
    const record = kernel.approve({
      intent: validateMissionIntent(intent()),
      proposedAuthority: proposal,
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-420",
    });
    // A proposal was actually submitted: both the record and proposal_hash
    // must be present, or this test would silently degrade to template mode.
    expect(record.proposed_authority).toBeDefined();
    expect(record.proposal_hash).toBeDefined();

    const intentSnapshot = structuredClone(record.intent);
    const proposalSnapshot = structuredClone(record.proposed_authority);
    const authoritySetSnapshot = structuredClone(record.authority_set);
    const anchors = {
      intent_hash: record.intent_hash,
      proposal_hash: record.proposal_hash,
      authority_hash: record.authority_hash,
    };

    kernel.transition(record.id, "suspend");
    // Re-read from the store, not transition()'s return value: setState()
    // returns a spread of its in-memory input record ({ ...record, state,
    // version }), so asserting against that return value would prove only
    // that the spread copied the field, never that the PERSISTED column was
    // left untouched. kernel.get() round-trips through rowToRecord, the same
    // path a fresh process restart would take.
    const afterSuspend = kernel.get(record.id) as MissionRecord;
    kernel.transition(record.id, "resume");
    const afterResume = kernel.get(record.id) as MissionRecord;

    for (const fresh of [afterSuspend, afterResume]) {
      expect(fresh.intent).toEqual(intentSnapshot);
      expect(fresh.proposed_authority).toEqual(proposalSnapshot);
      expect(fresh.authority_set).toEqual(authoritySetSnapshot);
      expect(fresh.intent_hash).toBe(anchors.intent_hash);
      expect(fresh.proposal_hash).toBe(anchors.proposal_hash);
      expect(fresh.authority_hash).toBe(anchors.authority_hash);
    }
    // Mutable fields DID advance, distinguishing them from the immutable value.
    expect(afterResume.state).toBe("active");
    expect(afterResume.version).toBeGreaterThan(afterSuspend.version);
    expect(afterSuspend.version).toBeGreaterThan(record.version);
  });
});

describe("actor binding at approval (@spec mission-substrate#actor-binding)", () => {
  it("binds the Mission Context to the client_id Actor handle at approval, and the binding round-trips unchanged", () => {
    const record = approve(intent(), 301);
    expect(record.client_id).toBe("ap-agent");
    const stored = kernel.get(record.id);
    expect(stored?.client_id).toBe("ap-agent");
  });
});

describe("mission reference unguessability (@spec mission-substrate#reference)", () => {
  it("the Mission Reference's random component carries at least 128 bits of entropy", () => {
    const record = approve(intent(), 302);
    const suffix = record.id.replace(/^msn_/, "");
    const decoded = Buffer.from(suffix, "base64url");
    expect(decoded.length).toBeGreaterThanOrEqual(16); // 128-bit floor; the kernel mints 18 bytes (144 bits)
  });

  // Length is not entropy: these test the SOURCE the helper draws from, not
  // merely the length of one identifier from one call site.
  it("newMissionId draws at least 18 bytes (144 bits) from a caller-injected random source", () => {
    let requestedSize: number | undefined;
    const observedSource = (size: number) => {
      requestedSize = size;
      return randomBytes(size); // still the real cryptographic source
    };
    const id = newMissionId(observedSource);
    expect(requestedSize).toBe(MISSION_ID_ENTROPY_BYTES);
    expect(requestedSize).toBeGreaterThanOrEqual(18);
    expect(id).toMatch(/^msn_/);
  });

  it("newMissionId's default source is node:crypto's randomBytes and needs no argument", () => {
    const id = newMissionId(); // no source supplied: exercises the default parameter itself
    const decoded = Buffer.from(id.replace(/^msn_/, ""), "base64url");
    expect(decoded.length).toBe(MISSION_ID_ENTROPY_BYTES);
    // The runtime check above proves the OUTPUT is shaped like the entropy
    // source's; this grounds the SOURCE identity itself: the default
    // parameter is bound to node:crypto's randomBytes, imported by name, not
    // a same-named local or an unrelated random function.
    const src = readFileSync(new URL("../src/kernel/mission-id.ts", import.meta.url), "utf8");
    expect(src).toContain('import { randomBytes } from "node:crypto"');
    expect(src).toMatch(/source:\s*\(size:\s*number\)\s*=>\s*Buffer\s*=\s*randomBytes/);
  });

  it("successive draws are distinct (sanity check, not a substitute for the entropy proof above)", () => {
    const ids = new Set(Array.from({ length: 1000 }, () => newMissionId()));
    expect(ids.size).toBe(1000);
  });

  it("the four known msn_ minting sites all call the single newMissionId helper", () => {
    const sites = [
      "../src/kernel/kernel.ts",
      "../src/kernel/expansion.ts",
      "../src/kernel/template.ts",
      "../src/kernel/child-delegation.ts",
    ];
    for (const rel of sites) {
      const src = readFileSync(new URL(rel, import.meta.url), "utf8");
      expect(src.includes("newMissionId()"), `${rel} calls newMissionId()`).toBe(true);
    }
  });

  // Closes the class, not just the four known instances: a FIFTH minting
  // site added later, in a file this test does not name, would still be
  // caught, because every file in kernel/ is scanned, not only the four
  // above.
  it("no file in kernel/ other than mission-id.ts itself constructs an msn_ id inline", () => {
    const dirUrl = new URL("../src/kernel/", import.meta.url);
    const files = readdirSync(dirUrl).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));
    expect(files.length).toBeGreaterThan(10); // sanity: the scan found the real kernel dir
    expect(files).toContain("mission-id.ts");
    for (const f of files) {
      if (f === "mission-id.ts") continue; // the one file allowed to construct it
      const src = readFileSync(new URL(f, dirUrl), "utf8");
      expect(src.includes("msn_${"), `${f} has no inline msn_ construction`).toBe(false);
    }
  });
});

describe("Mission Record immutability (@spec mission#mission-record)", () => {
  // Implementation fields that are not Mission Record members, and issuer-held state associated with the Mission outside
  // the logical record (Status's `schedule`, Containment's `containment`; #1879 option A).
  const NOT_RECORD_MEMBERS = new Set([
    "version",
    "derivation_count",
    "grant_id",
    "status_list_idx",
    "projected_from",
    "schedule",
    "containment",
  ]);
  const members = (r: MissionRecord) =>
    Object.fromEntries(
      Object.entries(structuredClone(r)).filter(
        ([k]) => k !== "state" && k !== "termination" && !NOT_RECORD_MEMBERS.has(k),
      ),
    );

  it("every member but state and termination keeps its persisted value across a derivation, suspend, resume and revoke; termination is written only at revoke", () => {
    // A Mission no other test creates: approvals replay by approval_event_id.
    const record = approve(intent(), 1873);
    const created = kernel.get(record.id) as MissionRecord;
    const before = members(created);
    expect(created.termination).toBeUndefined();
    kernel.gateDerivation(record.id);
    expect(members(kernel.get(record.id) as MissionRecord)).toEqual(before);
    for (const action of ["suspend", "resume", "revoke"] as const) {
      kernel.transition(record.id, action);
      const fresh = kernel.get(record.id) as MissionRecord;
      expect(members(fresh)).toEqual(before);
      if (action !== "revoke") expect(fresh.termination).toBeUndefined();
    }
    const terminated = kernel.get(record.id) as MissionRecord;
    expect(terminated.state).toBe("terminated");
    expect(terminated.termination?.reason).toBe("revoked");
  });
});

describe("lifecycle (@spec status#legal-transitions)", () => {
  it("enforces the legal-transitions table with idempotent success", () => {
    const r = approve(intent(), 2);
    expect(kernel.transition(r.id, "suspend").state).toBe("suspended");
    expect(kernel.transition(r.id, "suspend").state).toBe("suspended"); // idempotent
    expect(kernel.transition(r.id, "resume").state).toBe("active");
    expect(() => kernel.transition(r.id, "resume")).toThrow(LifecycleConflictError); // resume exception
    const revoked = kernel.transition(r.id, "revoke");
    expect(revoked.state).toBe("terminated");
    expect(revoked.termination?.reason).toBe("revoked");
    expect(() => kernel.transition(r.id, "suspend")).toThrow(LifecycleConflictError); // terminal
    // idempotent on terminal: same resulting state AND reason, no new version
    expect(kernel.transition(r.id, "revoke")).toMatchObject({
      state: "terminated",
      termination: { reason: "revoked" },
      version: revoked.version,
    });
  });

  it("gates derivation on state and derivation cap (@spec mission#lifecycle)", () => {
    const r = approve(intent({ requested_derivation_limit: 2 }), 3);
    expect(kernel.get(r.id)?.derivation_limit).toBe(2);
    kernel.gateDerivation(r.id);
    kernel.gateDerivation(r.id);
    expect(() => kernel.gateDerivation(r.id)).toThrow(GateError);
    const r2 = approve(intent(), 4);
    kernel.transition(r2.id, "suspend");
    expect(() => kernel.gateDerivation(r2.id)).toThrow(/suspended/);
  });

  it("@spec mission#derivation-issuance-policy: derivation_limit is min(policy ceiling, requested), never the request copied verbatim", async () => {
    // A LOCAL kernel whose policy ceiling (5) is narrower than one request and
    // wider than another, proving the clamp engages in both directions and
    // that omission defers entirely to the policy ceiling.
    const { privateKey } = await generateKeyPair("ES256");
    const localKernel = new MissionKernel({
      issuer: ISS,
      policy: { ...DERIVATION_POLICY, derivation_limit_ceiling: 5 } as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["ap-agent"], ["bob"]),
      statusKey: privateKey,
      statusKid: "as-status",
    });
    const localApprove = (over: Record<string, unknown>, n: number) =>
      localKernel.approve({
        intent: validateMissionIntent(intent(over)),
        subject: { iss: ISS, sub: "alice" },
        approver: { iss: ISS, sub: "bob" },
        clientId: "ap-agent",
        approvalEventId: `apev-clamp-${n}`,
      });
    // Requested (20) exceeds the ceiling (5): clamped down to the ceiling.
    expect(localApprove({ requested_derivation_limit: 20 }, 1).derivation_limit).toBe(5);
    // Requested (2) narrows below the ceiling (5): the narrower request wins.
    expect(localApprove({ requested_derivation_limit: 2 }, 2).derivation_limit).toBe(2);
    // Omitted request: the deployment's own ceiling applies unchanged, never
    // "unbounded by omission".
    expect(localApprove({}, 3).derivation_limit).toBe(5);
  });

  it("expiry clock: past expires_at the mission is expired and non-deriving", async () => {
    // A Mission can no longer be CREATED already expired: intake refuses an
    // already-past requested ceiling, and insertRecord refuses a record whose
    // effective expiry is not later than its creation instant. So the expiry
    // clock is exercised the way it actually runs, by advancing an injected
    // clock past a Mission that was live when it committed.
    const { privateKey } = await generateKeyPair("ES256");
    let clock = new Date("2026-07-01T00:00:00Z");
    const localKernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["ap-agent"], ["bob"]),
      statusKey: privateKey,
      statusKid: "as-status",
      now: () => clock,
    });
    const r = localKernel.approve({
      intent: localKernel.validateIntent(intent({ expires_at: "2026-07-01T01:00:00Z" })),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: "apev-expiry-clock",
    });
    expect(localKernel.gateDerivation(r.id).state).toBe("active");
    clock = new Date("2026-07-01T02:00:00Z");
    expect(() => localKernel.gateDerivation(r.id)).toThrow(GateError);
    expect(localKernel.get(r.id)).toMatchObject({
      state: "terminated",
      termination: { reason: "expired", terminated_at: "2026-07-01T01:00:00Z", version: 2 },
    });
  });
});

// The Controller's Basic Governance Gate (@spec mission-substrate#basic-gate)
// is realized here, not by the resource-side PDP: gateActive and
// gateDerivation are the AS's state-gated issuance and derivation paths. The
// active predicate is a whitelist (`state === "active"`), so any persisted
// value outside the recognized MissionState set fails closed by construction,
// never by an explicit blocklist entry.
describe("basic governance gate: state-gated issuance and derivation (@spec mission-substrate#basic-gate)", () => {
  it("active predicate true -> gateActive and gateDerivation proceed", () => {
    const r = approve(intent(), 400);
    expect(kernel.gateActive(r.id).state).toBe("active");
    expect(kernel.gateDerivation(r.id).state).toBe("active");
  });

  it("active predicate false -> gateActive and gateDerivation refuse, for every recognized non-active state", () => {
    // @spec mission#lifecycle (#705): the non-active states are `suspended`
    // and `terminated`; `terminated` is swept with every registered reason.
    const nonActive: Array<[string, string | null]> = [
      ["suspended", null],
      ...["revoked", "expired", "completed", "superseded", "parent_terminated"].map(
        (reason): [string, string | null] => ["terminated", JSON.stringify({ reason })],
      ),
    ];
    nonActive.forEach(([state, termination], i) => {
      const r = approve(intent(), 401 + i);
      kernel.db
        .prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?")
        .run(state, termination, r.id);
      expect(() => kernel.gateActive(r.id), `${state} ${termination}`).toThrow(GateError);
      expect(() => kernel.gateDerivation(r.id), `${state} ${termination}`).toThrow(GateError);
    });
  });

  it("a persisted state value outside the recognized lifecycle set fails closed, never treated as active", () => {
    const r = approve(intent(), 410);
    kernel.db.prepare("UPDATE missions SET state = ? WHERE id = ?").run("quantum_supervened", r.id);
    try {
      kernel.gateActive(r.id);
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(GateError);
      expect((e as GateError).reason).toBe("mission_not_active");
    }
    try {
      kernel.gateDerivation(r.id);
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(GateError);
      expect((e as GateError).reason).toBe("mission_not_active");
    }
  });
});

describe("signed status (@spec status#mission-status-response)", () => {
  it("emits a JWS with the mission object and audience-scoped authority", async () => {
    const r = approve(intent(), 6);
    const jws = await kernel.signedStatus(r.id, { audience: RESOURCE, requester: "svc:test", nonce: "n1" });
    const [h, p] = jws.split(".");
    const header = JSON.parse(Buffer.from(h as string, "base64url").toString());
    const payload = JSON.parse(Buffer.from(p as string, "base64url").toString());
    expect(header.typ).toBe("mission-status-response+jwt");
    expect(payload.mission.state).toBe("active");
    // @spec status#mission-status-response — `state`, `expires_at` and
    // `fresh_until` are REQUIRED on the dedicated response.
    expect(payload.mission.expires_at).toBe(r.expires_at);
    expect(Number.isNaN(Date.parse(payload.mission.fresh_until))).toBe(false);
    expect(payload.nonce).toBe("n1");
    expect(payload.authorization_details[0].resource).toBe(RESOURCE);
  });
});

describe("signed status freshness cap (@spec status#mission-status-caching)", () => {
  // "The AS MUST NOT set `mission.fresh_until` later than the response's
  // `exp`, nor, when it advertises `mission_max_stale_seconds`
  // ({{as-metadata}}), later than the response's `iat` plus that value." The
  // cap is enforced inside `signedStatus`, so it holds for every caller, not
  // only the HTTP surfaces that pass a lifetime.
  const ceiling = Number(MISSION_MAX_STALE_SECONDS);
  const claims = async (freshnessSeconds?: number) => {
    const r = approve(intent(), 40 + (freshnessSeconds ?? 0));
    const jws = await kernel.signedStatus(r.id, {
      requester: "svc:test",
      ...(freshnessSeconds === undefined ? {} : { freshnessSeconds }),
    });
    const payload = JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString());
    return { iat: Number(payload.iat), exp: Number(payload.exp), freshUntil: Date.parse(payload.mission.fresh_until) };
  };

  it("never publishes fresh_until or exp beyond the advertised ceiling on a direct call", async () => {
    const { iat, exp, freshUntil } = await claims();
    expect(freshUntil).toBeLessThanOrEqual((iat + ceiling) * 1000);
    expect(exp).toBeLessThanOrEqual(iat + ceiling);
  });

  it("honors a requested lifetime shorter than the ceiling", async () => {
    const requested = Math.max(1, Math.floor(ceiling / 10));
    const { iat, exp, freshUntil } = await claims(requested);
    expect(exp).toBe(iat + requested);
    expect(freshUntil).toBe((iat + requested) * 1000);
    expect(exp).toBeLessThan(iat + ceiling);
  });

  it("caps a requested lifetime longer than the ceiling at the ceiling", async () => {
    const { iat, exp, freshUntil } = await claims(ceiling * 10 + 600);
    expect(exp).toBe(iat + ceiling);
    expect(freshUntil).toBe((iat + ceiling) * 1000);
  });

  it("never publishes fresh_until later than the response's own exp, at any requested lifetime (#1535)", async () => {
    for (const requested of [undefined, 1, Math.max(1, Math.floor(ceiling / 10)), ceiling, ceiling * 10 + 600]) {
      const { exp, freshUntil } = await claims(requested);
      expect(freshUntil, `requested ${requested}`).toBeLessThanOrEqual(exp * 1000);
    }
  });
});

describe("introspection projection freshness cap (@spec status#introspection-projection, #1724 C4)", () => {
  // "The AS sets `fresh_until` no later than the time of the response plus
  // any advertised `mission_max_stale_seconds`." The projection shares the
  // signed response's cap, so a requested horizon beyond the ceiling is cut
  // to it.
  const ceiling = Number(MISSION_MAX_STALE_SECONDS);
  const project = (n: number, freshnessSeconds?: number) => {
    const r = approve(intent(), n);
    const beforeS = Math.floor(Date.now() / 1000);
    const projected = kernel.introspectionProjection(
      r,
      { disclose: new Set() },
      freshnessSeconds === undefined ? {} : { freshnessSeconds },
    );
    const afterS = Math.floor(Date.now() / 1000);
    return { beforeS, afterS, freshUntilS: Date.parse(projected.fresh_until as string) / 1000 };
  };

  it("caps a requested horizon longer than the advertised ceiling at the ceiling, from the time of the response", () => {
    const { beforeS, afterS, freshUntilS } = project(535001, ceiling * 10 + 600);
    expect(freshUntilS).toBeGreaterThanOrEqual(beforeS + ceiling);
    expect(freshUntilS).toBeLessThanOrEqual(afterS + ceiling);
  });

  it("honors a horizon within the ceiling, the default included", () => {
    const requested = Math.max(1, Math.floor(ceiling / 10));
    const shorter = project(535002, requested);
    expect(shorter.freshUntilS).toBeGreaterThanOrEqual(shorter.beforeS + requested);
    expect(shorter.freshUntilS).toBeLessThanOrEqual(shorter.afterS + requested);
    const byDefault = project(535003);
    expect(byDefault.freshUntilS).toBeLessThanOrEqual(byDefault.afterS + ceiling);
  });
});
