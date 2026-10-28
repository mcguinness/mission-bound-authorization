# Clean Go port progress

## C04: verified working tree, uncommitted; review pending

- **Branch / worktree:** `go-port-clean`, `/Users/jakub/devel/mission-bound-authorization/.worktrees/go-port-clean`.
- **BASE:** `ce6f3e72483946f9786a092b0522380508d095a4`, origin/main at clean setup; retained despite upstream movement. No inherited Go code.
- **Last committed checkpoint / HEAD:** `db117600c`, reviewed C03 anchors (210 changed lines). Earlier separate checkpoints: C02 `a4a4c949c` (174), C01 `5b7fe69ae` (200), C00 `6713069fe` (160).
- **Frozen TS reference:** `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`; `src/` tree `27fb0be7ae9a51d74a3d598a3e77dc5992e1820e`. Not repinned to newer source.
- **Donor:** `donor/go-port-before-reconstruction` at `3b3fd36dbd10518d6068a34b8c251ef287b94d95`. Old main and abandoned learning worktree remain untouched.
- **Authorization / prerequisite:** learner approved C03 commit and C04 implementation only; C04 commit and C05 implementation not authorized. C01–C03 remain the runtime foundation.
- **Reading:** frozen `src/packages/mission-core/test/anchors.test.ts`, its source `src/packages/mission-core/src/{anchors,canonicalize}.ts`, and OAuth binding Integrity Anchors/Canonicalization Rules/Test Vectors. FOUNDATION_MAP.md aliases AT/A/J/D.
- **C04 scope:** tests and this checkpoint only. No runtime, dependency or API changes; temporary mutations restored byte-for-byte against HEAD.
- **Golden map:** C03 TestAnchorIntentVector already pins intent vector 1 bytes/hash. New TestAnchorRemainingVectors pins authority-set vector 1 bytes/hash, intent vector 3 hash, and authority-entry hash; additional local JCS byte expectations for the latter two are labeled as local, not invented TS byte assertions. TestAnchorReorderedEntryVector reproduces the TS reordered-entry case. Together these cover the four anchor hashes in the inspected frozen AT file, not every later-profile consumer.
- **Sampled evidence:** TestAnchorSampledInvariants uses PCG seeds (1,2), 128 valid samples, nested objects/Unicode keys and guaranteed distinct array elements. Tests key-order invariance, canonical idempotence, anchor invariance, canonical roundtrip and value/array-order tamper refusal. Unexpected errors fail immediately; no continue/skip path hides failed computations.
- **Regression witnesses:** flipping one computed digest bit makes all new fixed-vector cases fail; forcing ComputeAnchor to receive an unsupported channel makes sampled case 000 fail on the unexpected error. Both mutations restored, then complete tests pass. These failures exercise behavior, not imports/build errors.
- **Fresh verification:** Go 1.27.0 build, complete tests (`-count=2 -shuffle=on`) and vet pass. Go 1.27.2 race tests pass. Git confirms all pre-existing source/tests/go.mod unchanged. No TS runner or integration deployment executed.
- **Patch scope / size:** core/anchors_golden_test.go, core/anchors_property_test.go and this checkpoint only. Against `db117600c`: 137 additions + 19 deletions = 156 changed lines, including new files; whitespace checks pass. Cumulative net diff from BASE: 744 additions, not one patch. Earlier committed slice sizes remain 160/200/174/210.
- **Interpretation:** fixed vectors detect a consistently wrong producer/verifier that roundtrips alone could miss; deterministic sampled checks exercise invariants beyond those examples. Neither proves arbitrary JSON correctness, whole-family parity, authenticated approval or replay protection.
- **Reference limits:** C01's strict malformed-input difference and C02's explicit Go adapter semantics remain. Additional typ consumers/canonicalDigest and all uninspected capabilities stay in the broader inventory; Phase 0 is not closed by this suite.
- **Not implemented:** C05–C11, typed Mission Intent/records, approval/authority derivation, snapshots, lifecycle, persistence, issuance and runtime. Scenario IDs 0–14 remain not-started.
- **Review / learning:** C04 review/explain-back pending; C03 review approved, not an inferred understanding claim.
- **Question:** why can a broken implementation pass compute/verify roundtrips while failing a pinned TS hash vector?
- **Open decisions:** Phase 0 inventory closure and D-01 remain open; D-02/D-03 and D-05 direct/core scope retained through pinned historical records, not expanded into new approvals.
- **Next:** review C04 against `db117600c`, commit only when asked. C05 required-only typed Intent needs its frozen intake/date/URI/UTF-16 audit and mandatory 400-line preflight before implementation; resplit or request an exception if the complete safe boundary cannot fit. Stop here.
