# Clean Go port progress

## C01: verified working tree, uncommitted; review pending

- **Branch / worktree:** `go-port-clean`, `/Users/jakub/devel/mission-bound-authorization/.worktrees/go-port-clean`.
- **BASE:** `ce6f3e72483946f9786a092b0522380508d095a4`, origin/main at clean setup; no inherited Go code.
- **Last committed checkpoint / HEAD:** `6713069fe`, reviewed C00 documentation only, 160 additions. C00 pre-write checks established HEAD==BASE, clean status/diff, no go-impl tree and no Go donor ancestry.
- **Frozen TS reference:** `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`; `src/` tree `27fb0be7ae9a51d74a3d598a3e77dc5992e1820e`. Upstream has moved; neither pin was advanced.
- **Donor:** `donor/go-port-before-reconstruction` at `3b3fd36dbd10518d6068a34b8c251ef287b94d95`. Old main and abandoned learning worktree, including R01, remain untouched.
- **Prerequisite / authorization:** C00 committed on request; learner authorized C01 only. No commit or C02 authorized.
- **Reading:** frozen `src/packages/mission-core/src/strict-json.ts`, `test/anchors.test.ts` under that package; OAuth binding Integrity Anchors lines 2355–2375 and Canonicalization Rules. See FOUNDATION_MAP.md aliases S/AT/D.
- **C01 capability:** stdlib-only Go 1.27 module plus `core.ParseStrict`, returning nil/bool/string/float64/arrays/maps for exactly one JSON value. Rejects decoded duplicate names, trailing data, malformed Unicode, all 66 noncharacters and binary64 overflow; errors return no partially decoded value.
- **Numeric / Unicode contract:** finite numbers round to binary64, underflow can become zero, negative zero survives parsing; legitimate U+FFFD and supplementary characters remain valid. String spelling/data are not normalized. Wire bytes are not retained.
- **Implementation boundary:** json/v2 supplies strict syntax, duplicate/Unicode/overflow checks. A small decoded-value walk adds the I-JSON noncharacter exclusion, including object names and nested values. Callers must apply their own wire-size/schema bounds.
- **Test evidence:** `core/parse_test.go`: TestParseStrictRejectsInvalidJSON, TestParseStrictRejectsNoncharacters (all 66 code points in strings/names/nested values), TestParseStrictValues (typed results, separate object scopes, rounding/limits/negative zero).
- **Regression witness:** tests first failed against json/v2-only parsing because escaped/literal noncharacters were accepted, including keys and nested values. After adding the walk, all pass. This demonstrates a relevant behavioral failure, not a compilation failure.
- **Fresh verification:** `GOTOOLCHAIN=go1.27.0 go -C go-impl test -count=1 -cover ./...` and `go vet ./...` pass; 100% statement coverage is not protocol completeness. Go 1.27.2 race tests pass. Module list contains only this module; no dependencies/go.sum.
- **Patch scope / size:** go.mod, core/parse.go, core/parse_test.go and three documentation updates. Actual full patch against `6713069fe`: 180 additions + 20 deletions = 200 changed lines, including new files; whitespace checks pass. Cumulative net diff from BASE: 320 additions. C00 remains the only branch commit.
- **Reference difference:** stricter malformed Unicode/noncharacter/overflow refusal than frozen TS parsing, as required by the pinned draft. No malformed-input parity or whole-profile conformance claim. No TS tests executed.
- **Not implemented:** C02–C11, canonicalization, hashing/anchors, Mission schemas, intake size limits, authority, snapshots, lifecycle, storage and issuance. All end-to-end scenarios 0–14 remain not-started; no donor status inherited.
- **Review / learning:** C01 review and explain-back pending; C00 continuation approved, not an inferred understanding claim.
- **Question:** why must `{"amount":100,"\u0061mount":10000}` be rejected before an ordinary map decoder can discard the duplicate name?
- **Open decisions:** Phase 0 inventory closure and D-01 remain open; D-02/D-03 and D-05 scope retained through pinned historical records, not expanded into new approvals.
- **Next:** review C01's complete patch against `6713069fe`, commit only when asked; C02 canonicalization requires separate authorization and preflight. Stop here.
