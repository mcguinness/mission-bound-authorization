# Clean Go port progress

## C02: verified working tree, uncommitted; review pending

- **Branch / worktree:** `go-port-clean`, `/Users/jakub/devel/mission-bound-authorization/.worktrees/go-port-clean`.
- **BASE:** `ce6f3e72483946f9786a092b0522380508d095a4`, origin/main at clean setup; no inherited Go code. Upstream has moved, but this base is retained.
- **Last committed checkpoint / HEAD:** `5b7fe69ae`, C01 strict parsing, reviewed and committed on request (180 additions + 20 deletions). C00 is `6713069fe`, documentation only, 160 additions. No inherited donor commits.
- **Frozen TS reference:** `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`; `src/` tree `27fb0be7ae9a51d74a3d598a3e77dc5992e1820e`. Not repinned to newer checkout source.
- **Donor:** `donor/go-port-before-reconstruction` at `3b3fd36dbd10518d6068a34b8c251ef287b94d95`. Old main and abandoned learning worktree remain untouched.
- **Prerequisite / authorization:** C01 committed; learner authorized C02 only. No C02 commit or C03 implementation authorized.
- **Reading:** frozen `src/packages/mission-core/src/canonicalize.ts`, JCS group in `src/packages/mission-core/test/anchors.test.ts`, OAuth binding Canonicalization Rules and Integrity Anchors I-JSON rules. FOUNDATION_MAP.md aliases J/AT/D; installed Go 1.27 json/v2.Marshal and jsontext.Value.Canonicalize documentation.
- **C02 capability:** `CanonicalizeJSON` marshals using json/v2, requires C01's ParseStrict to accept the resulting JSON, then uses jsontext JCS. UTF-16 object-key ordering, array order, string/URI spelling and binary64 number serialization are tested. No hashing, anchor API or Mission schema.
- **Go adapter contract:** struct tags/custom marshalers use stdlib semantics; raw JSON uses json.RawMessage/jsontext.Value, not []byte (base64 data). Nil slices/maps become empty arrays/objects; float32 uses its marshaled spelling. Unsupported/nonfinite/invalid I-JSON input yields empty result plus error. Custom marshalers are responsible for preserving source data.
- **Test evidence:** `core/canonical_test.go`: TestCanonicalizeJSONValues covers parsed/raw/custom inputs, UTF-16 order, TS array-order/ordinary-JSON fixtures, number boundaries, no URI/Unicode normalization and idempotence. TestCanonicalizeGoValues covers adapter representations; TestCanonicalizeRejectsInvalidValues checks direct/nested raw/custom and Go input refusal.
- **Regression witness:** before adding prevalidation, tests fail because jsontext canonicalization saturates +/-1e309 to the largest finite magnitude and permits noncharacters. With ParseStrict before canonicalization, those inputs are refused and tests pass. This is a relevant behavioral failure, not a build failure.
- **Fresh verification:** Go 1.27.0 uncached complete tests and vet pass; Go 1.27.2 race tests pass. C01 parsing tests remain unchanged and pass. No external dependencies added; no TS tests executed.
- **Patch scope / size:** core/canonical.go, core/canonical_test.go and this checkpoint only. Against `5b7fe69ae`: 154 additions + 20 deletions = 174 changed lines, including new files; whitespace checks pass. Cumulative net diff from BASE is 454 additions; committed C00/C01 remain separate 160/200-line patches.
- **Reference difference:** stricter malformed Unicode/noncharacter/overflow refusal than frozen TS parsing, required by the pinned draft. Go adapter representations are not a portable arbitrary-object hash contract; no malformed-input parity or whole-profile conformance claim.
- **Not implemented:** C03–C11, hashes/anchors, Mission schemas/intake bounds, approval/authority, snapshots, lifecycle, stores and issuance. Scenario IDs 0–14 remain not-started.
- **Review / learning:** C02 review/explain-back pending; C01 review approved, not an inferred learner-understanding claim.
- **Question:** why must 1e309 be refused before canonicalization instead of accepting a canonicalizer's finite saturated result?
- **Open decisions:** Phase 0 inventory closure and D-01 remain open; D-02/D-03 and D-05 direct/core scope retained through pinned historical records, not expanded into new approvals.
- **Next:** review the full C02 patch against `5b7fe69ae`, commit only when asked. C03 envelope/hash/verification needs separate authorization and preflight. Stop here.
