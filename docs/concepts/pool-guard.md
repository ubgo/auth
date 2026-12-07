# The pool guard

You will make sure no code of yours takes a second database connection while the library holds a request's transaction, and catch it in your tests and on staging when it does. The mistake is one line (a hook that reads through your `*sql.DB` instead of `auth.Conn(ctx)`), it passes every test on a pool with connections to spare, and under load it stops the server: with a pool of N, N requests each hold their transaction's connection and wait forever for a second one. [`auth.PoolGuard`](ds:block?id=core-poolguard-7mw4kc2r) turns it into an error at the first such statement.

Use this guide if your app has an operation hook, a data hook, a provider or OAuth hook (`oauthprovider.AccessRule`, `oauth.ValidateProfile`, …), a plugin of your own, or anything that runs inside `a.Tx`. Since v0.1.17 `authtest.New` guards every test's pool by default, so a test suite built on it already catches the mistake.

## Before you start

- [Transactions › Step 6](transactions.md#step-6--hooks-run-inside-the-transaction): which hooks run inside the transaction, and why a second connection deadlocks.
- [Test your app](../start/testing.md): the `authtest` harness.
- The example is [`examples/pool-guard`](../../examples/pool-guard/): every password sign-in adds a row to the app's own sign-in log from an operation hook. `go test ./pool-guard` in `examples/` runs the checks below.

## Step 1 — Read and write through the transaction

Code that runs inside the library's transaction reads and writes through [`a.Conn(ctx)`](ds:block?id=core-conn-5kq2wn8x) (or `a.One`, `a.Each`, `a.Exec`), which returns the open transaction for `ctx`, or the pool when there is none. The example's hook:

<!-- ds:block id=poolguard-signinlog-7vm3kq2d -->
**app.signInLog** · [`examples/pool-guard/main.go:146-165`](../../examples/pool-guard/main.go#L146-L165)

```go
func (a *app) signInLog() auth.OperationHook {
	return auth.OperationHook{
		Match: []auth.EndpointID{password.EndpointSignIn},
		After: func(ctx context.Context, _ *auth.Call, _ any) error {
			conn, err := a.auth.Conn(ctx)
			if err != nil {
				return err
			}
			rows, err := conn.QueryContext(ctx, countSignIns)
			if err != nil {
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, insertSignIn, a.auth.Now())
			return err
		},
	}
}
```
<!-- /ds:block hash=994e81 -->

Its row commits or rolls back with the session. A write that must survive a rollback (a failed attempt counted against a limit) goes in `a.AfterTx` instead, which runs after the transaction ends.

## Step 2 — Let the tests catch the mistake

The same hook written against the app's pool:

<!-- ds:block id=poolguard-ownpoolsigninlog-2wq9kn5m -->
**ownPoolSignInLog** · [`examples/pool-guard/main_test.go:28-44`](../../examples/pool-guard/main_test.go#L28-L44)

```go
func ownPoolSignInLog(a *app, db *sql.DB) auth.OperationHook {
	return auth.OperationHook{
		Match: []auth.EndpointID{password.EndpointSignIn},
		After: func(ctx context.Context, _ *auth.Call, _ any) error {
			var before int
			if err := db.QueryRowContext(ctx, countSignIns).Scan(&before); err != nil {
				return err
			}
			conn, err := a.auth.Conn(ctx)
			if err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, insertSignIn, a.auth.Now())
			return err
		},
	}
}
```
<!-- /ds:block hash=8c6627 -->

`authtest.New` opens its SQLite through a guard. The guard learns which pool connection holds which request's transaction (the library begins every transaction with a context carrying its marker), and fails any later statement that carries that marker on another connection with a [`PoolViolation`](ds:block?id=core-poolviolation-3qx9nd6w) wrapping [`auth.ErrSecondPoolConn`](ds:block?id=core-errsecondpoolconn-8vk2qm4t). With one sign-in, on a pool with connections to spare, [`TestPoolGuard_AHookOnTheAppsOwnPoolFails`](ds:block?id=testpoolguard-ahookontheappsownpoolfails-8vn3kq7w&assert=true) sees the sign-in fail at that read and roll back:

<!-- ds:block id=testpoolguard-ahookontheappsownpoolfails-8vn3kq7w -->
**TestPoolGuard_AHookOnTheAppsOwnPoolFails** · [`examples/pool-guard/main_test.go:97-108`](../../examples/pool-guard/main_test.go#L97-L108)

```go
func TestPoolGuard_AHookOnTheAppsOwnPoolFails(t *testing.T) {
	e, b := newEnv(t, ownPoolSignInLog)
	b.Post("/auth/password/sign-in", map[string]string{"identifier": alice, "password": secret}).Expect(http.StatusInternalServerError)
	v := e.PoolGuard.Violations()
	if len(v) != 1 || v[0].Call != auth.PoolCallQuery || !errors.Is(v[0], auth.ErrSecondPoolConn) {
		t.Fatalf("violations = %+v, want the hook's query", v)
	}
	if n := signInLogRows(t, e.DB); n != 0 {
		t.Fatalf("sign-in log rows = %d, want 0: the sign-in rolled back", n)
	}
	e.PoolGuard.Reset() // provoked on purpose; the harness would fail the test at its end
}
```
<!-- /ds:block hash=81c186 -->

You do not have to assert anything: the harness fails the test when it ends for every violation the guard saw, with the stack of the statement. A test that provokes one on purpose, like this one, reads `e.PoolGuard.Violations()` and calls `e.PoolGuard.Reset()`.

- A test that opens its own pool wraps it: [`authtest.OpenGuardedDB`](ds:block?id=authtest-openguardeddb-dk96v4nj) for a driver registered by name, [`authtest.GuardDB`](ds:block?id=authtest-guarddb-mhavmbr2) for a connector. A pool passed with `authtest.WithDB` is the test's own and is never wrapped by the harness.
- [`authtest.WithoutPoolGuard()`](ds:block?id=authtest-withoutpoolguard-9zm79ah4) opens the SQLite unguarded, for one test that must take a second connection on purpose, or while you move a hook to `Conn(ctx)`. It is the opt-back for a suite that the new default makes fail.

## Step 3 — Report it on staging

A staging server sees code paths the tests missed. Open its pool through the guard in report-only mode: the statement still runs, and each violation goes to your log with its stack:

<!-- ds:block id=poolguard-openpool-4kq8wn3v -->
**openPool** · [`examples/pool-guard/main.go:116-127`](../../examples/pool-guard/main.go#L116-L127)

```go
func openPool(driver, dsn string, staging bool) (*sql.DB, *auth.PoolGuard, error) {
	if !staging {
		db, err := sql.Open(driver, dsn)
		return db, nil, err
	}
	return auth.OpenGuardedDB(driver, dsn,
		auth.PoolGuardReportOnly(),
		auth.PoolGuardOnViolation(func(v auth.PoolViolation) {
			log.Printf("pool guard: %v\n%s", v, v.Stack)
		}),
	)
}
```
<!-- /ds:block hash=8e5e47 -->

`auth.PoolGuardReportOnly()` lets the statement run; `auth.PoolGuardOnViolation(fn)` hands each violation to `fn` on the goroutine that made the call (it must not use the database); the guard keeps at most [`auth.MaxPoolViolations`](ds:block?id=core-maxpoolviolations-5ht7wx3n) of them for `Violations()`. A driver with a connector constructor of its own (`pgx`'s `stdlib.GetConnector`, `mysql.NewConnector`) is wrapped with `sql.OpenDB(auth.NewPoolGuard(connector, opts...))`. [`TestPoolGuard_StagingReportsAndAnswers`](ds:block?id=testpoolguard-stagingreportsandanswers-3mq7wk4n&assert=true) runs the mistaken hook on such a pool: the sign-in answers 200 and the guard holds the violation.

Leave the guard off in production: it adds a map lookup under a mutex to every statement, and a deadlock it would catch there is already a deadlock.

## Step 4 — What the guard cannot see

- A statement that waits for a connection when the pool has none free never reaches the driver: that is the deadlock itself. [`TestHookConn_PoolOfNDoesNotDeadlock`](ds:block?id=testhookconn-poolofndoesnotdeadlock-t7dujbaj&assert=true) catches it the other way, with N concurrent requests on a pool of N.
- A `*sql.Stmt` prepared earlier and run on a connection where it is already prepared, and a pool the guard does not wrap.
- Two pools on one guard look like a second connection: one guard per pool.

## Try it

```sh
cd examples
go test -v ./pool-guard
```

```text
--- PASS: TestPoolGuard_TheAppsHookPasses (0.29s)
--- PASS: TestPoolGuard_AHookOnTheAppsOwnPoolFails (0.27s)
--- PASS: TestPoolGuard_StagingReportsAndAnswers (0.23s)
PASS
```

The staging pool's log line for the mistaken hook:

```text
pool guard: auth: a second pool connection was taken while this request's transaction holds one; read through auth.Conn(ctx) (query)
goroutine 94 [running]:
…
```

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| Tests that passed before v0.1.17 fail with `auth: a second pool connection was taken …` | A hook reads an `*sql.DB` of its own inside the library's transaction; `authtest.New` now guards by default | Read through `auth.Conn(ctx)`; pass `authtest.WithoutPoolGuard()` to that test while you move it |
| A test fails at its end, listing violations nobody asserted | The guard saw a statement the test did not provoke on purpose | Fix the code the stack names; `Reset()` only in a test that provokes it |
| `SQLITE_BUSY` or a hang on a staging pool in report-only mode | The violating statement is a write that waits for the transaction's write lock: the deadlock itself | Move that write to `Conn(ctx)` or `AfterTx` |
| Every request hangs under load, nothing in the log | A second connection inside the transaction on a full pool; the guard is not on that pool | Put the guard on staging (Step 3), or run the pool-of-N test |

## Next

- [Transactions](transactions.md): the library's transaction, `Conn`, `AfterTx` and hooks.
- [Test your app › Step 1](../start/testing.md#step-1--build-the-app-on-the-harness): the harness and its guard.
- [Security checklist › A second pool connection](../extending/12-security-checklist.md#7-a-second-pool-connection-inside-the-librarys-transaction): the test a plugin's change needs.
