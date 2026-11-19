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
There is no network API, version CAS, expiry write, or multiwriter service claim.
