# Clean Go port progress

## C03: verified working tree, uncommitted; review pending

- **Branch / worktree:** `go-port-clean`, `/Users/jakub/devel/mission-bound-authorization/.worktrees/go-port-clean`.
- **BASE:** `ce6f3e72483946f9786a092b0522380508d095a4`, origin/main at clean setup; retained despite upstream movement. No inherited Go code.
- **Last committed checkpoint / HEAD:** `a4a4c949c`, reviewed C02 JCS (174 changed lines). Earlier separate checkpoints: C01 `5b7fe69ae` (200 changed lines), C00 `6713069fe` (160 additions).
- **Frozen TS reference:** `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`; `src/` tree `27fb0be7ae9a51d74a3d598a3e77dc5992e1820e`. Not repinned to checkout source.
- **Donor:** `donor/go-port-before-reconstruction` at `3b3fd36dbd10518d6068a34b8c251ef287b94d95`. Old main and abandoned worktree remain untouched.
- **Authorization / prerequisite:** learner approved C02 commit and C03 implementation only. C03 commit/C04 implementation not authorized; C01/C02 are prerequisites, not copied donor foundations.
- **Reading:** frozen `src/packages/mission-core/src/anchors.ts`, vector 1/prefix tests and canonical envelope in `src/packages/mission-core/test/anchors.test.ts`; OAuth binding Integrity Anchors/Canonicalization Rules/Test Vectors. FOUNDATION_MAP.md aliases A/AT/D.
- **C03 capability:** private concrete envelope `{typ,iss,value}`, SHA-256 over JCS bytes, `sha-256:` plus unpadded base64url, public Anchor/ComputeAnchor/VerifyAnchor and four core domain constants. C01/C02 strictly validate the entire envelope, including issuer/type strings.
- **Verification contract:** recompute and compare against a trusted expected anchor. Missing/unknown algorithm prefixes are errors, not fallback; mismatched/malformed digests under the known prefix return false without error, matching TS. Invalid input propagates error and no successful result.
- **Trust boundary:** issuer spelling and object type are committed, not authenticated. No signatures, issuer trust, approval/schema validation, replay protection or algorithm negotiation. External JSON must use ParseStrict before ordinary map decoding loses duplicates, or use raw JSON wrappers accepted by C02.
- **Test evidence:** `core/anchors_test.go`: TestAnchorIntentVector pins exact envelope bytes and TS vector 1 hash; TestAnchorBindsEveryEnvelopeMember changes type, issuer, issuer spelling and value independently; TestVerifyAnchorAlgorithmAndDigest covers prefix refusal/digest mismatch; TestAnchorRejectsInvalidEnvelope covers invalid type/issuer, unsupported values, duplicates, overflow and nested noncharacters.
- **Regression witness:** temporarily replaced the supplied issuer with an empty string in ComputeAnchor's envelope. The vector and issuer/issuer-spelling assertions failed for the intended reason. Restored issuer; all tests pass. No faulty mutation remains.
- **Fresh verification:** default `go -C go-impl version` selects Go 1.27.0. Build, uncached complete tests and vet pass; Go 1.27.2 race tests pass. Earlier parser/JCS tests unchanged. No dependencies added; no TS tests executed.
- **Patch scope / size:** core/anchors.go, core/anchors_test.go and this checkpoint only. Against `a4a4c949c`: 191 additions + 19 deletions = 210 changed lines, including new files; whitespace checks pass. Cumulative net diff from BASE: 626 additions, not a single patch. C00/C01/C02 remain separate 160/200/174-line commits.
- **Reference limits:** malformed-input refusal remains stricter than TS where required by the pinned draft. Go adapter semantics remain explicit; no whole-profile conformance claim. Remaining TS vectors and deterministic sampled properties belong to C04; later-profile typ consumers remain in the broader inventory.
- **Not implemented:** C04–C11, typed Mission schemas, approval/authority derivation, snapshots, lifecycle, persistence, issuance and runtime. Scenario IDs 0–14 remain not-started.
- **Review / learning:** C03 review/explain-back pending; C02 review approved, not an inferred understanding claim.
- **Question:** if anyone can compute this hash with an arbitrary issuer string, what trusted fact is still needed before treating the committed Intent as approved?
- **Open decisions:** Phase 0 inventory closure and D-01 remain open; D-02/D-03 and D-05 direct/core scope retained via pinned historical records, not expanded into new approvals.
- **Next:** review C03 against `a4a4c949c`, commit only when asked. C04 remaining goldens/sampled invariants needs separate continuation authorization and preflight. Stop here.
