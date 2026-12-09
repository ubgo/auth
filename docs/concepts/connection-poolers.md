# Connection poolers

`Migrate` and `SweepIfDue` work behind a connection pooler in transaction mode (PgBouncer with `pool_mode = transaction`, the usual setting of a shared host) and on a direct connection alike, from v0.1.12 on. Requests always did; this page is about the two calls that take a cross-process lock: why they did not work behind such a pooler before, what they do now, and what each engine and option means there.

## Before you start

You have an app on `ubgo/auth` with Postgres reached through a pooler, or you are about to put one in front of it. Nothing needs configuring: the default lock is the one that works through the pooler. Read [Migrations and maintenance](migrations-and-maintenance.md) first for what `Migrate` and `SweepIfDue` do.

## What went wrong

A pooler in transaction mode lends a client a server connection for one transaction at a time; a statement outside a transaction goes to whichever server connection is free. A `*sql.Conn` pins the client's connection to the pooler, not the pooler's connection to Postgres.

Up to v0.1.11 `Migrate` and `SweepIfDue` took `pg_advisory_lock`, a session-level lock, on a pinned connection, and released it with `pg_advisory_unlock` on the same connection. Behind a transaction pooler the lock ran on one server connection and the unlock on another, where it is a no-op that returns false. The lock then stayed held by a pooled server connection that no client owned. The next start's `Migrate` waited for it until the pooler happened to close that connection, often for ever, and the next `SweepIfDue` the same, so the sweep stopped running. Nothing reported it. When a start happened to land on the holding connection the lock was granted at once (session locks are re-entrant), which hid the fault; two starts could then even migrate at the same time.

## What the library does now

The default on Postgres is the transaction-level advisory lock, [`pg_advisory_xact_lock`](ds:block?id=core-postgresxactlock-4k8nds3w), held for exactly the transaction that does the work. The server ends it when that transaction commits or rolls back, or when its connection ends, never on a statement of the client's; a pooler gives one transaction one server connection, so the lock is taken and ended on the same one and cannot be left held.

**`Migrate`** is `sqlb/contrib/migrate`'s auto mode, which takes the same lock (`ubgo_auth_migrate`, the key every earlier release took) as the first statement of every transaction it opens: one to create and read the ledger, then one per change, which reads the ledger again under the lock, skips the change if another process made it meanwhile, and otherwise makes it and writes its ledger row, and commits. A failure keeps the changes before it applied and leaves the failed one neither applied nor recorded. A second start waits at each transaction and then finds the work done; two starts of different releases stay correct too, since every change is judged on the ledger as it is under the lock.

**Waiting for the lock.** A process that finds the key held never waits inside a statement. Each attempt is a transaction of its own whose first statement is `pg_try_advisory_xact_lock`, rolled back at once when another process holds the key; between attempts nothing is open, and the pause starts at 50 ms and doubles up to one second. `LockSession` waits the same way with `pg_try_advisory_lock` outside any transaction. A statement blocked on a lock holds a snapshot, and `CREATE INDEX CONCURRENTLY` waits for every older snapshot to end, so a process waiting inside `pg_advisory_xact_lock` or `pg_advisory_lock` while another built an index concurrently under the same key was waited for by the build it waited for: Postgres failed one of them with `deadlock detected` (SQLSTATE 40P01) and could leave the index invalid. Up to v0.1.13 the default wait did exactly that.

**`SweepIfDue`** opens one transaction on a connection of its own that takes the lock and reads the last run; `Sweep` then runs on the pool's other connections, its statements committing as they always did; the run is recorded in the lock's transaction, and its commit ends the lock. A failed sweep rolls the transaction back and records nothing, so the next call tries again, as before.

**`LockedTx`** (an app's own start-up work, and the organization plugin's `EnsureOwners` under `EnsureOwnersLock`) takes the same transaction-level lock as the first statement of the transaction it runs the work in, waiting the same way, so it is safe behind the pooler too ([Your own start-up work: LockedTx](migrations-and-maintenance.md#your-own-start-up-work-lockedtx)).

## Each engine

| Engine | Lock | Behind a transaction pooler |
|---|---|---|
| Postgres | `pg_advisory_xact_lock` inside the transaction that does the work | safe |
| Postgres, `LockSession` | `pg_advisory_lock` on a pinned connection for the whole run, the lock of v0.1.11 | unsafe: direct connections and session pools only |
| MySQL | `GET_LOCK` on a pinned connection for the whole run; for `Migrate` by default under a name of the connection's database (plus the old server-wide `ubgo_auth_migrate` where `auth_migrations` exists), so two databases on one server do not wait on each other | unchanged; MySQL has no transaction-level lock, and its DDL commits implicitly, so there is no transaction to hold one |
| SQLite | `Migrate`: a lock row in `ubgo_auth_migrate_lock` for the whole run; `SweepIfDue`: none | no pooler; SQLite has one writer at a time, but auto mode reads the schema before it writes, so two starts take turns on the lock row |

MySQL and SQLite take the same lock whatever the kind.

## Questions a deploy raises

**Two starts at once.** Each takes the lock in turn, change by change; the one that loses a race reads the ledger again under the lock and skips what the other applied. Exactly one of them applies each change. Of several sweeps at once exactly one runs; the others wait and find it done, or, with `LockTimeoutSkip`, skip.

**A process killed mid-migration or mid-sweep.** Its transaction ends with its connection: the pooler closes the server connection a client abandoned inside a transaction, Postgres rolls the transaction back, and the lock goes with it. A cancelled context rolls the transaction back the same way. A change it was making is neither applied nor recorded, and the next start makes it; a sweep it was running is not recorded, and the next call sweeps again, which `Sweep`'s idempotence makes harmless.

**Long migrations and timeouts.** A change holds its transaction, and the lock, for as long as it runs, and is active the whole time, so `idle_in_transaction_session_timeout` on the server and PgBouncer's `idle_transaction_timeout` do not end it; `statement_timeout` applies to each statement as before. The sweep's lock transaction is different: it sits idle while `Sweep` runs on other connections, so a server `idle_in_transaction_session_timeout` shorter than a sweep ends it; the rows are deleted, the run is not recorded, `SweepIfDue` returns the commit's error, and the next call sweeps again. Keep that timeout longer than a sweep takes, or unset for the app's role. A waiting process tries the lock in short transactions until the context ends, or until `LockConfig.Wait` runs out, and then fails with `auth.ErrLocked`; the server's `lock_timeout` is left to the work's own statements, since no statement waits for the lock. Between tries it holds no transaction, so behind a transaction pooler it holds no server connection while it waits; PgBouncer's `query_wait_timeout` limits how long a client waits for a server connection, not for a lock.

**Migrations that cannot run in a transaction.** None: every change auto mode makes to auth's tables runs in one transaction on Postgres and SQLite, so the transaction's lock covers all of it. A plugin of your own cannot ask for a statement outside a transaction (a hand-written `Migration` is a list of statements run in one transaction); run such a statement, `CREATE INDEX CONCURRENTLY` for example, from your own deploy step. If that step holds the same key (`pg_advisory_lock(auth.AdvisoryKey("ubgo_auth_migrate"))`, or `sqlb/contrib/migrate` under the same lock name) while another instance starts, the starting `Migrate` waits between tries and holds no snapshot, so the build finishes and `Migrate` then finds its work to do; wait the same way in your own step, never inside one blocked `pg_advisory_lock`.

**The pool size.** `SweepIfDue` holds one connection for its lock and needs another for `Sweep`, as before; `Migrate` needs one. With a pool of one (`SetMaxOpenConns(1)`, or one left after a connection the app holds for something else, such as a `LISTEN`), `Sweep` waits for a connection the lock holds and never gets it: take `auth.WithSweepLock(auth.LockConfig{Kind: auth.LockNone})` there (two processes may then both sweep on the same day, which is harmless), and give the run a limit with `auth.WithSweepTimeout` so a mistake shows up as a timed-out run rather than a sweep that never ends.

## Choosing the lock

The default needs no option. `auth.WithMigrationLock` and `auth.WithSweepLock` take an [`auth.LockConfig`](ds:block?id=core-lockconfig-8m3dkt6x) (kind, a lock of your own, name, wait, and for the sweep what to do on a timeout); the table, the snippets and the refusals are in [Migrations and maintenance › Choose the locks](migrations-and-maintenance.md#choose-the-locks). `sqlb/contrib/migrate` has the same names and shape for its migration ledger, so an app that uses both configures them alike.

## Check

`integration/pooler_test.go` starts Postgres 17 and PgBouncer 1.25 in Docker, with a shared host's pooler settings (transaction mode, `max_prepared_statements = 200`, its pool sizes and timeouts) and other traffic running through the same pooler:

- three rounds of three processes starting at once on a fresh database, each with its own pool: every migration applied exactly once; then three sweeps at once: exactly one runs;
- a start cancelled while its migration waits on a table lock, one killed (a child process, `SIGKILL`) at the same point, and a sweep killed inside its work;
- after each, `pg_locks` holds no advisory lock, granted or waited for, and the next start or sweep finishes within fifteen seconds.

With the session lock of v0.1.11 put back, the concurrent starts collide (two apply the same migration) and the lock is left held by an idle pooled connection. `TestLocks_OnPostgres` covers the session kind on a direct connection, `LockNone`, the waits, a context deadline and a sweep that tries once and skips. Run it with `task test:pooler` (Docker required; it skips without).

## Next

- [Migrations and maintenance](migrations-and-maintenance.md): the ledger, the commands, the sweep.
- [Databases](databases.md): the engines and the connection settings.
