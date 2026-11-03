# Go port: clean, learning-oriented reconstruction

This plan supersedes the abandoned R00–R10 reconstruction, not the full-port destination. The branch starts with documentation only; current implementation and review status live in PROGRESS.md.

## Independent pins

| Input | Identity / role |
|---|---|
| BASE: clean Git starting point | `ce6f3e72483946f9786a092b0522380508d095a4`, fetched `origin/main`; no `go-impl/` tree |
| Frozen TS behavioral reference | `0788b4dc172b817c8677b4ebc8c6fbcebb4e7945`; `src/` tree `27fb0be7ae9a51d74a3d598a3e77dc5992e1820e` |
| Committed Go donor | `donor/go-port-before-reconstruction` at `3b3fd36dbd10518d6068a34b8c251ef287b94d95` |
| Abandoned attempt | `go-learning-reconstruction` at `9feac0463`, plus uncommitted R01 source/tests/docs in its own worktree |
| Historical roadmap/decisions | `91a0ffc312a2f56801f1639f092d7b0e731aeffd:go-impl/{PORT_PLAN,PROGRESS}.md`; read on demand, never copy its completion claims |

The Git base and TS reference serve different purposes. Read frozen code, tests and draft sections explicitly through Git at the reference SHA, not from this checkout's newer source. Baseline advancement is a separate decision. Label claims as draft requirement, reference behavior or narrative; record intentional differences, including stricter malformed-input refusal.

Build the complete Go reimplementation of the frozen reference, not just the headless kernel. Use one Acme invoice/payment example through intent, approval, bounded authority, execution, delegation, revocation and evidence. An intent or unkeyed hash alone grants no authority. Learning determines order, not reduced scope.

## C00: prove the clean starting point

1. Preserve both old worktrees, donor refs and uncommitted files. No stash, reset, rebase, deletion, automatic WIP commit or main replacement.
2. Fetch origin immediately before setup and resolve BASE. If upstream moved from the reviewed pin, inspect intervening changes and recheck the no-Go premise; stop if it changed. Do not repin the TS reference.
3. Create `go-port-clean` directly from BASE, never local main or a Go donor. Actual worktree: `/Users/jakub/devel/mission-bound-authorization/.worktrees/go-port-clean`. It was moved, still empty, from the proposed sibling location because file tools could not create files outside the writable workspace root. `.worktrees/.gitignore` contains `*` as local placement metadata, not a patch file.
4. Before adding files, prove `HEAD == BASE`, empty `git diff BASE HEAD`, empty `git status --porcelain`, and no `git ls-tree HEAD -- go-impl` entry. Any failure stops setup.
5. Add only this short PORT_PLAN.md, fresh PROGRESS.md of at most 40 lines and FOUNDATION_MAP.md of at most 80 lines. No historical ledger, source, tests, go.mod or go.sum. Total C00 additions plus deletions must be below 400.
6. The fresh checkpoint records pins, placement, capability status, checks and next patch. All implementation and scenarios start not-started; no donor verification or learner understanding is inherited. The foundation map ties every scheduled C01–C11 capability to exact frozen source/test paths, acceptance/refusal behavior and dependencies before C01.
7. Review the complete diff, `git log --oneline BASE..HEAD` and ancestry. C00 must be documentation-only with no inherited Go commits. Commit only when asked; stop before C01.

## Patch and learning gates

- One runnable capability, its trust-boundary tests and a short progress update per patch. No inherited scaffolding just to remove it later.
- Before writing code, state the question, exact pinned reading, supported/refused/deferred inputs, observable acceptance, file scope and estimated additions plus deletions.
- Keep domain validation on concrete Go fields, not dynamic JSON maps or string-key dispatch. Opaque JSON belongs only at documented extension boundaries. Comment new types/fields and explain commitment, presence and trust distinctions at the relevant checks.
- Target 100–300 changed lines; hard ceiling 400, including tests, fixtures, documentation, generated/new/untracked files and deletions. Provisional estimates below are not exceptions.
- If a complete safe capability will not fit, stop before implementation and propose a coherent split or request an explicit exception. Never omit validation, negative tests or required behavior to meet a line target.
- Measure the entire patch from the last approved checkpoint, not the last edit. Review the combined tracked/staged delta to that checkpoint plus complete untracked files; count actual additions plus deletions for that same file set. Ordinary working-tree numstat misses new files. Reject binaries unless separately approved.
- The eventual commit must contain exactly the reviewed file set/content. Changes after approval require renewed review/checks. One accepted patch per commit; no combined 800-line checkpoint, donor merge/cherry-pick or blanket donor-directory restore.
- Also inspect the cumulative diff from BASE and each intervening commit's full stat. Report cumulative size separately: the port grows, but net diffs must not hide oversized intermediate imports or removals.
- Default: stop for review, commit when asked, then start the next patch only when authorized. No new uncommitted code on an unreviewed slice. A separately saved approved patch is possible only by explicit agreement.
- For code checkpoints, use the declared Go toolchain: `go -C go-impl test -count=1 ./...`, `go -C go-impl vet ./...`, formatting and whitespace checks. Add race/integration/browser checks at the relevant boundaries. Prove regression tests fail for the relevant defect and pass after the fix; a build failure is not coverage.
- Keep code review, verification, commit state and learning confirmation separate. Give pinned reading, inspectable inputs/outputs, a refusal case and one explain-back question per slice. Never infer learner understanding from green tests.
- Keep progress concise; add detailed capability/scenario rows when inspecting those surfaces, retaining stable CORE/INT/MOD/STACK/SPEC and scenario IDs. Broad inventory closure stays open; a thin checkpoint is not evidence of completeness.

## Initial sequence

Old R IDs are retired, not renumbered successes. Estimates include tests and progress. See PROGRESS.md for active status and FOUNDATION_MAP.md for exact frozen inputs and explicit gaps.

| Patch | Learning question / delivered boundary | Acceptance / estimate |
|---|---|---|
| C00 | Where does clean history start? | Exact origin base; no Go import; short plan, fresh checkpoint and frozen foundation map. 210–300 lines estimated; smaller allowed. |
| C01 | Which JSON can safely reach commitment code? | Go 1.27 stdlib-only module plus strict parser; refuse duplicates, trailing input, invalid Unicode/noncharacters and binary64 overflow; valid boundary tests. No anchor/kernel API. 170–260 lines. |
| C02 | How do equivalent JSON values become identical bytes? | JCS through strict parsing; ordering, numbers and strings; explicit tested Go/raw/custom-marshaler semantics. No hashing. 140–240 lines. |
| C03 | What exactly does a Mission anchor commit to? | Concrete private `{typ,iss,value}` envelope, SHA-256/prefix, compute/verify together; exact byte/hash fixture and issuer/type/value tamper tests. Not authenticated approval. 180–300 lines. |
| C04 | How do we prove compatibility beyond one example? | Remaining pinned goldens and deterministic fail-fast sampled invariants; no ignored errors or old test-file dump. Split by property group before work if necessary. 180–300 lines. |
| C05 | What is the smallest valid semantic task? | Required typed Intent; complete field/date/URI/UTF-16 validation, bounded wire admission, programmatic validation and commitment roundtrip; unsupported optionals refused. No raw-map facade. 300–400 lines; mandatory preflight sizing. |
| C06 | Which context is disclosure, not authority? | Presence-preserving purpose/task_bounds/success_criteria with wire/null/type/array/commitment tests. 180–300 lines. |
| C07 | What ceiling is the client requesting? | Requested derivation limit, finite integral binary64 rules and size-expansion regression; transport admission distinct from semantics. 160–280 lines. |
| C08 | What does language metadata establish? | goal_lang with complete syntax/Unicode checks; metadata is not authority. 120–240 lines. |
| C09 | Which facts were approved versus observed? | Untrusted record DTO/wire/null/time semantics and state/freshness predicates, including expiry equality. No snapshot approval claim, ID stub or transitions. 220–340 lines. |
| C10a | How can typed Intent decoding preserve omission without accepting null? | Repair C05–C08 decoding using MissionIntent as the schema, typed null-refusal hooks, named-field semantic checks and explanatory comments; retain every existing boundary/commitment assertion. No record acceptance. 250–350 lines. |
| C10b | How does a typed record retain required, nullable and optional wire facts? | Typed direct/core wire boundary and inventoried authority-entry representation; comment fields and distinguish omitted/null/empty inputs. Inventory frozen authority variants before choosing their types; no map-based schema validator or accepted snapshot. 300–400 lines; mandatory preflight sizing/resplit if needed. |
| C10c-1 | Is the decoded record consistent with its commitments? | PRIVATE record consistency over C10b: historical Intent/time, provenance/source-policy presence, identifiers, counters/ceilings, proposal/hash pairing and all anchor equality/refusal tests. No authority-semantic or accepted-record claim. 300–400 lines including tests/docs; mandatory preflight sizing. |
| C10c-2 | Do the recorded authority fields describe supported authority? | PRIVATE supported authority semantics: actions, amounts, constraints, selectors, child controls and binding contents. Inventory actual proposal-versus-derived rules and extension handling before implementation; compose with C10c-1 and refuse incomplete validation. 250–400 lines estimated; mandatory preflight/resplit. |
| C11 | How does an accepted snapshot prevent aliasing? | Only after BOTH C10c slices: owned state, detached views/buffers, JSON integration, zero-value refusal and atomic replacement tests. Consistency is not authenticated approval. 220–360 lines. |

C01–C04 build the former core foundation, not merely its migration. C05–C08 map to P1a-01/INT-01–04; C09–C11 to P1a-02/MOD-01 and the inspected state/expiry subset of MOD-02. No identifiers, lifecycle, storage or issuance hidden in record slices. Preserve the Acme inputs across slices. Neither C05 nor C10 may expose partially validated trusted APIs to fit the ceiling.

C10 was split into C10a–C10c after the learner rejected the uncommitted map-driven validator and approved a typed, commented repair. C10a repairs Intent first; C10b remains an untrusted wire boundary. The learner subsequently approved C10c-1 record consistency followed by C10c-2 authority semantics; C11 must wait for both, never treating commitment equality as semantic validation. Review and commit each slice separately.

## Remaining port: full scope, planned just in time

After C11, map each donor source/test/module difference to capabilities and equivalent named assertions. Do not require tree equality or copy missing files wholesale. Behavioral deviations need approval; donor evidence supplements the TS reference. Large Go commits must never become ancestors of this branch.

Expand each stage into individually budgeted capability patches before beginning it:

1. Mission IDs, lifecycle/generation/expiry rules, then persistence and real store failure/concurrency behavior without speculative interfaces.
2. Submission envelope/evidence, proposed authority carriage, authenticated approval, approved ceilings and provenance. Hash validity never substitutes for approval.
3. Authorization server and real HTTP/OAuth issuance, caller binding, token/claim verification and lifecycle gates; test receiving surfaces.
4. PDP decisions, PEP enforcement, downstream calls and agent execution; distinguish Mission ceiling from user business permissions.
5. Every implemented companion capability: delegation/attenuation, replay, revocation/containment, status/signals, evidence/receipts, offline/cross-domain verification. Enumerate exact frozen capabilities before scheduling; these groups permit no omissions.
6. Browser/BFF sessions, CSRF and real workflows. Browser JavaScript may be reused; illustrative React sketches do not establish runnable-demo parity.
7. All 15 headless scenarios (0–14), evaluation/operational surfaces and complete reference-parity/draft-conformance accounting. Add scenario coverage as prerequisites become available, not just at the end.

Phase 0 inventory closure and D-01 acceptance remain open. Preserve D-02/D-03 decisions and D-05 direct/core record scope via pinned historical records. No silently skipped dependencies, implicit conformance claims or unapproved parity deviations. No push, main cutover or upstream write without separate authorization.

## Current stop

Stop after the single authorized slice. Present its full patch against the prior accepted checkpoint, cumulative history and verification; commit and advance only with authorization. The next slice is recorded in PROGRESS.md.
