# Issuer-local Mission persistence

`issuer` is part of the parent `go-impl` module and has no database driver
dependency. Construct it with `issuer.New(store)`. The consumer-owned `Store`
interface requires only atomic insertion and lookup; the caller owns its lifetime.

The optional `issuer/sqlite` nested module depends on the parent, not the reverse.
Run its Go commands separately. Its driver requires CGO and a C compiler.
Use `sqlite.Open(ctx, path)` with a dedicated database in a private, trusted
directory, pass the result to `issuer.New`, and close the store when finished.
`Open` creates the file if it does not exist; it does not migrate schemas.

The issuer's creation path takes a `kernel.MissionSnapshot`, such as one
returned by `kernel.ParseMissionSnapshot(wire)`. Call
`iss.CreateMission(ctx, snapshot)`. Either conflicting key returns
`issuer.ErrDuplicate` without replacing the existing row. After reopening
the same store, call `iss.RecoverMission(ctx, missionID)`. The issuer revalidates
stored bytes and checks both indexes. On success, `snapshot.MarshalJSON()`
returns the original bytes. Use `errors.Is` to separate `issuer.ErrMissing`,
`issuer.ErrCorrupt`, and `issuer.ErrUnavailable`; the adapter preserves underlying
context errors.

Revalidation checks record consistency, not approval authenticity or liveness.
A database edit that leaves a valid snapshot with matching keys is not detected.
Creation and recovery do not evaluate expiry. There is no network API, event
publication, or multiwriter service claim.

## C16 conditional persistence

`CompareAndSwapState(ctx, observed, nextState)` is a low-level persistence step for
an already-decided change, not a public revoke operation. It constructs and
validates the successor inside issuer, patches only the top-level state/version
tokens, and preserves all other bytes, including opaque authority numbers and
whitespace. A change increments version once. Same-state requests, unknown target
states, and versions at or above 2^53 - 1 are refused. Lifecycle legality and
no-op handling are outside this primitive.

The optional `ConditionalStore` extends, but does not change, the C15 `Store`.
Older stores still support creation/recovery; a conditional request reports
`ErrConditionalUnsupported`. SQLite uses the existing three-column C15 schema
without migration or duplicate state/version columns. An atomic exact-BLOB CAS
binds ID, prior state/version and every other observed field. A valid forged
snapshot with the same state/version and recomputed authority commitments cannot
overwrite the stored authority. This is intentionally stricter than semantic
state/version equality: even a whitespace-only reserialization is stale.

`ErrStale` is distinct from `ErrMissing` and storage failures. The SQLite writer
lock covers both the conditional update and the missing/stale classification.
Failures roll back; successful writes leave approval-event uniqueness intact.
Context cancellation/deadline errors remain inspectable with `errors.Is`.
The raw store port is trusted and does not enforce issuer admission itself.

### Frozen-source trace

At `0788b4dc`, `src/services/authorization-server/src/kernel/kernel.ts:1211-1222`
applies expiry before the operation decision. `:2123-2171` wraps state mutation,
version increment, commit recording and descendant projection in one transaction.
For an ordinary active-to-revoked change, state/version change while authority,
commitments, approval event, identity, deadlines and other record fields survive.
Projection can also set `projected_from`; returning to active clears it. The
persisted row supplies the commit payload. `:2267-2307` enqueues the lifecycle
outbox event and records a terminal tombstone in that same caller transaction;
terminal cascades recursively participate. Publication waits for the outer commit.

## C17 expiry before operation

The pure C13/C14 decisions live in `internal/lifecycle`. The composition in
`issuer/internal/transition` uses issuer recovery and `CompareAndSwapState`. It
evaluates expiry at the supplied time using the admitted record's `expires_at`,
not the requested Intent deadline. At `0788b4dc`, `kernel.ts:1822-1830` checks
that deadline at millisecond precision and calls `setState` when due.

The expiry write completes before checking the requested operation. A due
suspended mission therefore stays expired even when resume is refused. Repeating
the refusal does not write again. A failed or stale write is returned without a
lifecycle conflict or a snapshot; the caller must choose whether to read again.
This composition does not add an `Issuer` method, authorize operations, or
implement descendant mutation, outbox, tombstones or publication.
