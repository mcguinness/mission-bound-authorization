import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ACTIVATION_POLICY_TYP,
  APPROVAL_POLICY_TYP,
  AUTHORITY_ENTRY_TYP,
  activationPolicyDigest,
  approvalPolicyDigest,
  authorityHash,
  canonicalize,
  computeAnchor,
  DuplicateMemberError,
  GOVERNED_POLICY_TYP,
  intentHash,
  isActivationPolicyRef,
  isIntegerText,
  parseJsonLocatingDuplicates,
  parseStrictJson,
  type RoundedInteger,
  verifyAnchor,
} from "../src/index.js";

const ISS = "https://as.example.com";

// Core § test-vectors, vector pair 1 + the flat-member intent of pair 3.
const INTENT_V1 = {
  goal: "Reconcile Q3 invoices",
  target_resources: ["https://erp.example.com"],
  expires_at: "2026-12-31T23:59:59Z",
};

const AUTHORITY_V1 = [
  {
    type: "mission_resource_access",
    resource: "https://erp.example.com",
    actions: ["invoices.read"],
  },
  {
    type: "mission_resource_access",
    resource: "https://erp.example.com",
    actions: ["journal-entries.write"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" } },
  },
];

const INTENT_V2 = {
  goal: "Reconcile Q3 invoices",
  target_resources: ["https://erp.example.com"],
  expires_at: "2026-12-31T23:59:59Z",
  requested_derivation_limit: 20,
};

describe("canonicalize (JCS)", () => {
  it("matches the core vector 1 intent envelope byte-for-byte", () => {
    const canonical = canonicalize({ typ: "mission-intent", iss: ISS, value: INTENT_V1 });
    expect(canonical).toBe(
      '{"iss":"https://as.example.com","typ":"mission-intent","value":{"expires_at":"2026-12-31T23:59:59Z","goal":"Reconcile Q3 invoices","target_resources":["https://erp.example.com"]}}',
    );
  });

  it("matches the core vector 1 authority-set envelope byte-for-byte", () => {
    const canonical = canonicalize({ typ: "mission-authority-set", iss: ISS, value: AUTHORITY_V1 });
    expect(canonical).toBe(
      '{"iss":"https://as.example.com","typ":"mission-authority-set","value":[{"actions":["invoices.read"],"resource":"https://erp.example.com","type":"mission_resource_access"},{"actions":["journal-entries.write"],"constraints":{"max_amount":{"amount":"500.00","currency":"USD"}},"resource":"https://erp.example.com","type":"mission_resource_access"}]}',
    );
  });

  it("preserves array order while sorting object members", () => {
    expect(
      canonicalize([
        { b: 1, a: 2 },
        { d: 3, c: 4 },
      ]),
    ).toBe('[{"a":2,"b":1},{"c":4,"d":3}]');
  });
});

describe("integrity anchors (core § test-vectors)", () => {
  it("vector 1 intent_hash", () => {
    expect(intentHash(ISS, INTENT_V1)).toBe("sha-256:sE_2V3NaDpGNYM8dH1tLpNJnj-RmaHN3FC6ZcbOLJSw");
  });

  it("vector 1 authority_hash", () => {
    expect(authorityHash(ISS, AUTHORITY_V1)).toBe(
      "sha-256:vUCCfjGulit9u0qJ0Z6pQSNerZtXMqRlfJNCr4PzLro",
    );
  });

  it("vector 3 intent_hash (flat requested_derivation_limit member)", () => {
    expect(intentHash(ISS, INTENT_V2)).toBe("sha-256:r--mF07yZfWRGV6N28A2u_8rUzIG-bNhpvFSS5FhoBk");
  });

  it("verifyAnchor round-trips and rejects unknown algorithm prefixes", () => {
    const anchor = intentHash(ISS, INTENT_V1);
    expect(verifyAnchor(anchor, "mission-intent", ISS, INTENT_V1)).toBe(true);
    expect(verifyAnchor(anchor, "mission-intent", ISS, INTENT_V2)).toBe(false);
    expect(() => verifyAnchor("sha3-256:abc", "mission-intent", ISS, INTENT_V1)).toThrow(
      /unrecognized anchor algorithm prefix/,
    );
  });

  it("an activation policy reference whose digest has an unrecognized algorithm prefix is refused", () => {
    const digest = activationPolicyDigest(ISS, { content_type: "application/json", content: "{}" });
    const ref = { id: "dispatch-policy", version: "1", digest };
    expect(isActivationPolicyRef(ref)).toBe(true);
    const body = digest.slice("sha-256:".length);
    expect(isActivationPolicyRef({ ...ref, digest: `sha-512:${body}` })).toBe(false);
    expect(isActivationPolicyRef({ ...ref, digest: `sha3-256:${body}` })).toBe(false);
  });

  it("domain separation: same value under different typ yields different anchors", () => {
    const a = intentHash(ISS, { x: 1 });
    const b = authorityHash(ISS, [{ x: 1 }] as never);
    expect(a).not.toBe(b);
  });
});

describe("parseStrictJson", () => {
  it("rejects duplicate member names (core § canonicalization)", () => {
    expect(() => parseStrictJson('{"a":1,"a":2}')).toThrow(DuplicateMemberError);
    expect(() => parseStrictJson('{"outer":{"a":1,"a":2}}')).toThrow(DuplicateMemberError);
  });

  it("parses ordinary JSON and round-trips through canonicalize", () => {
    const v = parseStrictJson('{"b": [1, 2.5, true, null], "a": "x\\n"}');
    expect(canonicalize(v)).toBe('{"a":"x\\n","b":[1,2.5,true,null]}');
  });

  it("rejects trailing input", () => {
    expect(() => parseStrictJson('{"a":1} garbage')).toThrow(SyntaxError);
  });

  it("keeps a __proto__ member as an own data member, whatever its value, and never as the object's prototype", () => {
    for (const [text, value] of [
      ['{"a":1,"__proto__":null}', null],
      ['{"a":1,"__proto__":7}', 7],
      ['{"a":1,"__proto__":"x"}', "x"],
      ['{"a":1,"__proto__":{"admin":true}}', { admin: true }],
    ] as const) {
      const v = parseStrictJson(text) as Record<string, unknown>;
      expect(Object.getPrototypeOf(v), text).toBe(Object.prototype);
      expect(Object.keys(v), text).toEqual(["a", "__proto__"]);
      expect(Object.getOwnPropertyDescriptor(v, "__proto__")?.value, text).toEqual(value);
      expect("admin" in v, text).toBe(false);
      expect(canonicalize(v as never), text).toBe(`{"__proto__":${JSON.stringify(value)},"a":1}`);
    }
    const nested = parseStrictJson('{"outer":{"__proto__":{"admin":true}}}') as {
      outer: Record<string, unknown>;
    };
    expect(Object.keys(nested.outer)).toEqual(["__proto__"]);
    expect("admin" in nested.outer).toBe(false);
  });

  it("rejects a duplicated __proto__ member", () => {
    expect(() => parseStrictJson('{"__proto__":null,"__proto__":{}}')).toThrow(
      DuplicateMemberError,
    );
  });
});

describe("rounded integers: a number binary64 reads as an integer though its text is not one (@spec commitments#algorithm, #2096)", () => {
  it("reads a number's text as an integer once the exponent is applied, and as no integer when a nonzero digit follows the point", () => {
    for (const text of [
      "0",
      "-0",
      "1",
      "100",
      "1.0",
      "1.000",
      "1e2",
      "1E+2",
      "1.5e1",
      "120e-1",
      "0.0",
      "0e-5",
      "-7",
      "9007199254740993",
    ]) {
      expect(isIntegerText(text), text).toBe(true);
    }
    for (const text of [
      "0.5",
      "1.0000000000000001",
      "1e-400",
      "-1e-1",
      "1.25e1",
      "125e-1",
      "0.99999999999999999",
      "9007199254740991.4",
    ]) {
      expect(isIntegerText(text), text).toBe(false);
    }
  });

  it("records each one with its path and text, at any depth, and only where the parsed value is an integer", () => {
    const text =
      '{"a":1.0000000000000001,"b":[0.99999999999999999,{"c":1e-400}],"d":1.5,"e":1.0,"f":1e2,"g":9007199254740993}';
    const rounded: RoundedInteger[] = [];
    const value = parseStrictJson(text, rounded) as Record<string, unknown>;
    expect(rounded).toEqual([
      { at: ["a"], text: "1.0000000000000001" },
      { at: ["b", 0], text: "0.99999999999999999" },
      { at: ["b", 1, "c"], text: "1e-400" },
    ]);
    // The parsed value is what JSON.parse reads, every number included.
    expect(value).toEqual(JSON.parse(text));
    expect(parseJsonLocatingDuplicates(text).roundedIntegers).toEqual(rounded);
  });
});

describe("parseJsonLocatingDuplicates (@spec commitments#algorithm, #2095)", () => {
  it("reports no location for text without a repeated member name, and parses it as parseStrictJson does", () => {
    const text = '{"a":[{"b":1},{"b":2}],"c":{"d":"x"}}';
    const { value, duplicates } = parseJsonLocatingDuplicates(text);
    expect(duplicates).toEqual([]);
    expect(value).toEqual(parseStrictJson(text));
  });

  it("locates each repeated member name by the member names and array indexes from the root, then the name", () => {
    expect(parseJsonLocatingDuplicates('{"a":1,"a":2}').duplicates).toEqual([["a"]]);
    expect(parseJsonLocatingDuplicates('{"o":{"p":{"q":1,"q":2}}}').duplicates).toEqual([
      ["o", "p", "q"],
    ]);
    expect(
      parseJsonLocatingDuplicates('{"ad":[{"t":"x"},{"t":"x","r":{"m":1,"m":1}}]}').duplicates,
    ).toEqual([["ad", 1, "r", "m"]]);
    expect(parseJsonLocatingDuplicates('[[{"k":1,"k":2}]]').duplicates).toEqual([[0, 0, "k"]]);
  });

  it("tells a member named 0 from the array index 0", () => {
    expect(parseJsonLocatingDuplicates('{"x":{"0":{"k":1,"k":2}}}').duplicates).toEqual([
      ["x", "0", "k"],
    ]);
    expect(parseJsonLocatingDuplicates('{"x":[{"k":1,"k":2}]}').duplicates).toEqual([
      ["x", 0, "k"],
    ]);
  });

  it("reports every repeat in document order, and reads on inside a repeated member's value", () => {
    const text = '{"z":{"b":1,"b":2},"a":1,"a":{"c":1,"c":2},"a":3}';
    expect(parseJsonLocatingDuplicates(text).duplicates).toEqual([
      ["z", "b"],
      ["a"],
      ["a", "c"],
      ["a"],
    ]);
  });

  it("keeps the last value of a repeated member, as JSON.parse does", () => {
    expect(parseJsonLocatingDuplicates('{"a":1,"a":2}').value).toEqual({ a: 2 });
  });

  it("refuses text that is not JSON with a SyntaxError, as parseStrictJson does", () => {
    expect(() => parseJsonLocatingDuplicates('{"a":1,"a":2} garbage')).toThrow(SyntaxError);
    expect(() => parseJsonLocatingDuplicates('{"a":1,')).toThrow(SyntaxError);
  });

  it("leaves parseStrictJson refusing at the first repeated member name", () => {
    expect(() => parseStrictJson('{"x":[{"k":1,"k":2}]}')).toThrow(DuplicateMemberError);
    expect(() => parseStrictJson('{"x":[{"k":1,"k":2}]}')).toThrow(
      'duplicate JSON member name: "k"',
    );
  });
});

// Core § integrity-anchors, the Authority Set entry commitment vector.
const ENTRY_COMMITMENT_V1 = {
  type: "mission_resource_access",
  resource: "https://erp.example.com",
  actions: ["invoices.read"],
  constraints: {
    resource_issued_after: "2026-07-01T00:00:00Z",
    resource_issued_before: "2026-09-30T23:59:59Z",
  },
  delegation: {
    max_depth: 2,
    allowed_delegates: [{ sub_profile: "ai_agent" }],
  },
};

describe("Authority Set entry commitment (@spec mission#entry-commitment)", () => {
  it("reproduces the core test vector exactly", () => {
    expect(computeAnchor(AUTHORITY_ENTRY_TYP, ISS, ENTRY_COMMITMENT_V1)).toBe(
      "sha-256:OUrwTnuirT29YxQmMSyiJce8W1PfGryvrVViQ1lJCqQ",
    );
  });

  it("resolves different member insertion order to the same digest", () => {
    const reordered = {
      delegation: {
        allowed_delegates: [{ sub_profile: "ai_agent" }],
        max_depth: 2,
      },
      actions: ["invoices.read"],
      constraints: {
        resource_issued_before: "2026-09-30T23:59:59Z",
        resource_issued_after: "2026-07-01T00:00:00Z",
      },
      resource: "https://erp.example.com",
      type: "mission_resource_access",
    };
    expect(computeAnchor(AUTHORITY_ENTRY_TYP, ISS, reordered)).toBe(
      computeAnchor(AUTHORITY_ENTRY_TYP, ISS, ENTRY_COMMITMENT_V1),
    );
  });
});

describe("policy snapshot digest domains (@spec approval-governance#governed-policy-root)", () => {
  const snapshot = { content_type: "application/json", content: '{"rules":{"max_entries":3}}' };
  const value = {
    content_type: snapshot.content_type,
    content: Buffer.from(snapshot.content, "utf8").toString("base64url"),
  };

  it("commits a root under mission-approval-policy and an evaluator under mission-activation-policy, never one for the other", () => {
    expect(APPROVAL_POLICY_TYP).toBe("mission-approval-policy");
    expect(approvalPolicyDigest(ISS, snapshot)).toBe(
      computeAnchor(APPROVAL_POLICY_TYP, ISS, value),
    );
    expect(activationPolicyDigest(ISS, snapshot)).toBe(
      computeAnchor(ACTIVATION_POLICY_TYP, ISS, value),
    );
    expect(approvalPolicyDigest(ISS, snapshot)).not.toBe(activationPolicyDigest(ISS, snapshot));
    expect(approvalPolicyDigest(ISS, snapshot)).not.toBe(
      computeAnchor(GOVERNED_POLICY_TYP, ISS, value),
    );
    // The digest is over bytes: the same bytes as text or as octets agree.
    expect(
      approvalPolicyDigest(ISS, { ...snapshot, content: Buffer.from(snapshot.content, "utf8") }),
    ).toBe(approvalPolicyDigest(ISS, snapshot));
  });
});

describe("governed policy digest (@spec mission#mission-record, #1503)", () => {
  // The reference construction of an `organizational` source's
  // `authority_source.policy.digest`: the envelope anchor with typ
  // `mission-governed-policy`, `iss` the governance authority that publishes
  // the policy, and `value` the policy's `{id, version, ceiling}`.
  const GOVERNANCE = "https://governance.example";
  const POLICY = {
    id: "ap-controls",
    version: "2026-09-01",
    ceiling: [
      {
        type: "mission_resource_access",
        resource: "https://erp.example.com",
        actions: ["invoices.read"],
        constraints: { vendors: ["acme"] },
      },
    ],
  };
  // The committed input, hand-written in JCS form, so the vector does not
  // merely echo computeAnchor.
  const CANONICAL =
    '{"iss":"https://governance.example","typ":"mission-governed-policy","value":{"ceiling":[{"actions":["invoices.read"],"constraints":{"vendors":["acme"]},"resource":"https://erp.example.com","type":"mission_resource_access"}],"id":"ap-controls","version":"2026-09-01"}}';
  const DIGEST = "sha-256:y3zFmhm-f9Q8og-xKJ9eJhVTgjEVLEIE2wcuPba3b0Q";

  it("reproduces the pinned vector from the policy and its governance authority", () => {
    const independent = `sha-256:${createHash("sha256").update(CANONICAL, "utf8").digest("base64url")}`;
    expect(independent).toBe(DIGEST);
    expect(canonicalize({ typ: GOVERNED_POLICY_TYP, iss: GOVERNANCE, value: POLICY })).toBe(
      CANONICAL,
    );
    expect(computeAnchor(GOVERNED_POLICY_TYP, GOVERNANCE, POLICY)).toBe(DIGEST);
    // Every committed member counts: another version, issuer, or domain differs.
    expect(
      computeAnchor(GOVERNED_POLICY_TYP, GOVERNANCE, { ...POLICY, version: "2026-09-02" }),
    ).not.toBe(DIGEST);
    expect(computeAnchor(GOVERNED_POLICY_TYP, "https://as.example.com", POLICY)).not.toBe(DIGEST);
    expect(computeAnchor(ACTIVATION_POLICY_TYP, GOVERNANCE, POLICY)).not.toBe(DIGEST);
  });
});
