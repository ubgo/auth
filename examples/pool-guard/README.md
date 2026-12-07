# Catch a second pool connection inside the library's transaction

Every password sign-in adds a row to the app's own sign-in log, in an operation hook that runs inside the sign-in's transaction. The hook reads and writes through `auth.Conn(ctx)`, the connection the transaction already holds. The same hook written against the app's `*sql.DB` takes a second connection from the pool while the transaction holds one, and with a pool of N, N sign-ins at once wait for each other forever. `auth.PoolGuard` catches that mistake at its first statement, on a pool with connections to spare: `authtest` puts it on every test's pool by default, and this program opens its pool through it on staging, in report-only mode.

The guide is [The pool guard](../../docs/concepts/pool-guard.md).

## Run it

```sh
cd examples
go run ./pool-guard
STAGING=1 go run ./pool-guard
```

It creates `pool-guard.db` (SQLite) in the current directory and listens on `http://localhost:8081`. With `STAGING` set the pool is opened through `auth.OpenGuardedDB` with `auth.PoolGuardReportOnly()`, and every violation is logged with the stack of the code that made it. Run the tests with `go test ./pool-guard`.

## What the tests check

```sh
go test -v ./pool-guard
```

```text
--- PASS: TestPoolGuard_TheAppsHookPasses (0.29s)
--- PASS: TestPoolGuard_AHookOnTheAppsOwnPoolFails (0.27s)
--- PASS: TestPoolGuard_StagingReportsAndAnswers (0.23s)
PASS
```

- `TestPoolGuard_TheAppsHookPasses`: the hook writes through `Conn(ctx)`; the row is written and the guard saw nothing.
- `TestPoolGuard_AHookOnTheAppsOwnPoolFails`: the hook reading through the app's own pool fails the sign-in (500) at that read, with one sign-in; the guard holds one `query` violation, and the sign-in rolled back with no row.
- `TestPoolGuard_StagingReportsAndAnswers`: on the staging pool the same mistake runs, the sign-in answers 200, and the guard holds the violation with its stack. The log line it writes:

```text
pool guard: auth: a second pool connection was taken while this request's transaction holds one; read through auth.Conn(ctx) (query)
goroutine 94 [running]:
…
```

## What this used

- [`auth`](https://pkg.go.dev/github.com/ubgo/auth): `Conn`, `OpenGuardedDB`, `NewPoolGuard`, `PoolGuardReportOnly`, `PoolGuardOnViolation`, `ErrSecondPoolConn`
- [`authtest`](https://pkg.go.dev/github.com/ubgo/auth/authtest): `New` (guarded by default), `WithDB`, `Env.PoolGuard`
- Related: [app-tests](../app-tests) has the same check in an app's test suite.
