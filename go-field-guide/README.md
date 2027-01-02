# Go Field Guide

From this directory, build with Go 1.27.0 and Git. The repository must
contain the Go commit, the draft snapshot and the referenced spec and TypeScript trees.
The original frozen donor commit `0788b4dc` is a provenance label. The
generator reads its identical `src` tree at `27fb0be7`, also reachable
through `85a5ed2d2` on main. A full history checkout suffices.

```sh
GOWORK=off go run .
```

Open the ignored `index.html` directly in a browser. All data, styles and
scripts travel with the file. No server, working tree or network is needed
to read it. The page distinguishes expected behavior from optional local test results.

## Serve on a computer or phone

Run one command in `go-field-guide/`. Each target refreshes the page first,
prints the URL and runs in the foreground. Stop it with Ctrl+C.

| Command | Where to open the printed URL |
| --- | --- |
| `make serve` | On this computer at http://127.0.0.1:8080/ |
| `make serve-mobile` | On a phone connected to the same trusted Wi-Fi |
| `make serve-mobile VIA=tailscale` | On a phone connected to your tailnet, including over cellular |

For Tailscale, connect both devices and have the `tailscale` CLI on the
computer's PATH. The server binds to the computer's Tailscale IPv4 address.
It never falls back to Wi-Fi or enables Funnel. No persistent Tailscale
configuration changes are needed. Tailnet access rules and the computer's
firewall must allow the selected port.

Add `PORT=9090` to choose another port. If Wi-Fi detection is ambiguous,
use `make serve-mobile LAN_IP=192.168.1.23` with the computer's actual
private address. On a Mac, `ipconfig getifaddr en0` often shows it.
Keep the computer awake while reading. The HTTP server has no login.
Anyone who can reach the listener can read the self-contained guide,
including its embedded source and test results. Only `/` and `/index.html`
are served.

After changes, run `make refresh` or `make observe` in another terminal
and reload the page on the phone. The server picks up the replacement file.

## Explore

- Start at the east containment checks. Use Previous and Next or select a
  numbered step. Tab to the inspector and use Left, Right, Home or End.
- Compare **omitted** with **empty** to see a change in retained input with
  the same candidate. Try **both** to see policy order and output order.
  **No fallback** stops at refusal with two nil result slices.
- Follow callers and callees from Architecture or Go path. The path is a
  curated reading sequence. A source marked as a reference lies outside
  the selected example. Test calls, interface dispatch and fixture reads
  have separate labels. SQLite is a separate module.
- Search for `checkCandidate`, `proposal_hash` or
  `resource-access.subset.exact-under-exact-literal`. Search distinguishes
  mapped requirements from contextual mentions. Follow local cross-references
  within each draft or move between headings with Previous and Next. External
  citations remain text. Three requirements have partial Go evidence.
- At step 2, open **Validating Proposed Entries** and follow the mapped
  submission check. Compare the admission branch for a nonempty proposal,
  an explicit empty array and omission. The payment refusal tests exercise
  separate inputs. They do not prove evidence ordering or OAuth responses.
- Selecting a declaration keeps it across all four inspector tabs. A missing
  lesson or test is labeled separately from general case evidence.
- Copy the URL fragment to revisit the same view in another copy of the
  page. Back restores the previous selection and reading position.

## Check

Run the standard-library generator tests here.

```sh
GOWORK=off go test -count=1 ./...
```

For a separate optional UI check, run `node browser-test.cjs` with Chrome
installed and `playwright-core` available to Node. The script opens the file
offline at three widths and checks cases, tabs, search and history. These
tools are unnecessary for the build and for reading the guide.

Exercise the actual library from the repository root with the pinned Go
tree checked out. Confirm all three named tests, ten regional derivation subtests and the
payment refusal cases pass.

```sh
(cd go-impl && GOWORK=off GOEXPERIMENT=jsonv2 go test -mod=readonly -count=1 -v ./issuer ./kernel -run '^Test(RegionalSubmission|RegionalDerivation|SubmissionPayment)$')
```

## Review and refresh

1. Fetch origin. Compare the Go branch and draft snapshot separately against
   the full revisions in [main.go](main.go). The generator uses Git blobs
   and ignores uncommitted library changes. The frozen and reviewed TypeScript
   references supply source leads independent of both inputs.
2. Review upstream changes before adjusting the pins. Each draft must match
   its manifest hash and its own review commit. Check the reading section,
   parent anchor, applicability and scope. Leave the repository ledger alone.
3. Review [journey.json](journey.json) and [cases.go](cases.go). The Go AST
   supplies declaration spans and table cells. Only known table expressions
   are decoded. The generator checks call names in the AST. Receiver identity,
   interface targets, conditional paths and explanations require human review.
   New syntax or missing references must be resolved before proceeding.
4. To inspect changed fingerprints without replacing the page or accepting
   them, run the following in this directory.

   ```sh
   candidate=$(mktemp)
   GOWORK=off go run . -review > "$candidate" && diff -u reviewed.json "$candidate"
   ```

   Review each difference against the source, including test constants,
   expected outputs, both bounds and refusal stages. Update only reviewed
   entries in [reviewed.json](reviewed.json). A line move outside a declaration
   needs no fingerprint change. The normal build fails on stale evidence and
   leaves any previously generated page at its old, visible revisions.
5. Repeat the library, generator and browser checks, then rebuild. Compare
   repeated builds for identical bytes. Keep the generated page local.

The fingerprints cover the indexed source and reviewed mappings. They do
not track every transitive dependency or demonstrate live authorization.
Authenticated disclosure, approval, issuance and enforcement remain outside
the regional proof.

## Flows and coverage

**Flows** adds eight walkthroughs with 26 decisions to the regional simulator.
Choose a decision to follow the input, outcome and refusal into a Go declaration,
named test, Go lesson or draft section. **Protocol** traces 20 interactions
across client, issuer, approver and resource lanes. Switch overlays to inspect
the implementation and remaining integration work. The diagram describes a
protocol, including optional branches. It is not a recorded execution trace.

**Specification** indexes 41 pinned documents and 3,088 requirements. A
manifest anchor may identify a broader section than the exact reading.
**Architecture** indexes 112 Go files across the library, SQLite and external review modules.

**Coverage** separates S00 through S15, 130 capabilities, 39 regression
controls and 36 derivation comparisons. A control and a scenario with the
same number are distinct. The curated catalog in coverage.json preserves
the Phase 3 register, preservation notes and compatibility ledger. The build
checks plan references and scenario source leads at the pinned revisions.
The comparison fixture supplies expected results for both TypeScript
revisions and Go. Only the Go side has observed runs here.

## Record and maintain results

Run these commands from this directory. Observation needs Go 1.27.0, tar,
a C compiler for SQLite and access to the pinned modules or a populated cache.

```sh
make check
make observe
make refresh
```

Observation exports the pinned go-impl tree to a temporary directory, runs
all three modules with caching of test results disabled and records terminal
events by package and full test name in ignored runs.json. Runs links each
named result back to its declaration. Parent tests and subtests are separate.
Receipts are trusted local input, without authentication. Never import an
untrusted receipt as independent evidence. No live service or TS run is implied.

Use `GOWORK=off go run . -runs path/to/receipt.json` to import another receipt
or `GOWORK=off go run . -runs -` to omit observations. A normal build reads
runs.json when present. A different toolchain, command, revision or tree
withholds outcomes and returns an error after rendering a stale warning.
A failed module also returns an error after rendering. Malformed input stops
generation. A missing test has no recorded outcome.

Refresh skips generation when inputs, toolchain and output are unchanged.
Changed builds replace the page atomically only if its bytes differ. The
Go field guide workflow checks the pinned Go tree against the checkout,
reviewed fingerprints, tests, reproducible rendering and offline navigation.
Review new pins explicitly. A successful build alone cannot promote a
context link to a reviewed mapping.

## Compare source revisions

Fetch origin first. Maintenance compares the reviewed Go tree to HEAD and
the reviewed TypeScript and draft trees independently to origin/main. The
frozen TypeScript tree stays fixed. Only committed changes are visible.
The displayed comparison is a snapshot, even when the file is opened later.
Use `make drift` for JSON or `make refresh` to update the offline page.
Override the comparisons with `go run . -drift -port HEAD -drafts origin/main
-reference origin/main`. Missing revisions fail explicitly. Renames appear as
deletion and addition. Reviewed pins and fingerprints never move automatically.

Maintenance recalculates changed function and test locations, draft headings,
manifest rows and scenario source lines on every comparison. Expand a file
to follow direct links into the reviewed guide. A removal means the ID or
declaration was missing at the compared path. A rename can cause this too.
A moved item retains identical indexed content. Review new and unlinked
items manually, including changes to types, package configuration, helper
calls and TypeScript behavior outside scenario leads. The index does not
infer transitive behavior. Review and update mappings before moving pins.

## Scenario progression

The scenario scale in progress.json is a human assessment of whole paths.
Absent describes a missing integrated path. Partial needs a linked decision
and an explanation of what remains. Implemented needs a complete path.
Tested also needs a named whole-scenario test in the source index. Independently
verified additionally requires a review reference. A test receipt never
promotes an assessment. Capabilities and regression controls keep their
own scopes and do not inherit scenario stages.

The first review records all scenarios as first assessments. On subsequent
reviews, set Baseline to the previous reviewed guide commit and Previous
to its row ID to Stage mapping. Inspect increases and decreases, check the
evidence and update the scenario fingerprint only after review. One way to
extract the prior stages from the repository root is given below.

```sh
git show HEAD:go-field-guide/progress.json | jq '.Rows | map_values(.Stage)'
```

## Continuous review

Maintain this directory on the Go port branch. Keep related implementation
and guide changes in the same branch or PR. Commit the Go changes first
so the guide can pin the immutable source revision in a follow-up commit.
A change confined to the guide never requires repinning Go.

1. Fetch origin and run `make drift`. For a PR or a topic branch with
   reference or draft changes, run `./check-drift.sh BASE` with its base
   commit. That command compares each changed upstream area to HEAD and
   otherwise uses origin/main. It also checks the branch against its common
   ancestor with origin/main so earlier branch changes, first pushes and
   manual runs are included. The report goes to guide-drift.json under
   RUNNER_TEMP or TMPDIR, falling back to /tmp. Use the same comparison
   flags with `go run .` to explore a proposed revision offline.
2. Review changed declarations, draft clauses and TypeScript leads.
   Check the receiving scenarios and refusal paths. For reference behavior
   changes run the port's existing `go-impl/interop/check.sh` with the
   candidate revision from the repository root. Preserve the frozen tree.
   Add a walkthrough or document the remaining gap for new public behavior.
3. Review the pin and fingerprint differences as described above. Update the
   progress baseline when reassessing scenarios. Run `make check`,
   `make observe`, `make refresh` and `node browser-test.cjs`. Verify
   the final page against the intended commits. Review unexplained losses.
4. For significant changes to behavior, mappings, coverage stages, navigation
   or lessons, use two independent Astra judges. Give each the built page,
   affected IDs, revisions and a fresh review brief. Ask the learning judge
   to click from the question to the reading, Go lesson, evidence and back,
   including a phone viewport. Ask the mapping judge to trace the same
   evidence against Git, including a refusal or a gap, and distinguish
   private proofs from public behavior. Both should inspect affected
   Maintenance links. Keep reports local, fix findings, and repeat affected
   checks before accepting claims.

The workflow checks relevant pull requests and pushes to main and go-port-*
branches. It also supports manual dispatch and a Monday 06:17 UTC schedule
once installed on the default branch. The scheduled job checks that branch.
An unpublished local branch needs local checks. The summary and JSON
artifact identify upstream changes for review. Any change under go-impl relative to its pin
fails the check. Reference and draft drift is advisory to allow the port
to lag deliberately. The workflow never changes pins or runs a model.
Astra review is a separate step for the agent maintaining the guide.
