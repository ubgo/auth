# Core options: switch operations off, detect the dialect, own the ids, retype columns, check Sec-Fetch-Site, bound the migration lock

Six options of `auth.New` that change how the core behaves rather than which plugins it runs, in one invite-only app:

- `auth.WithDisabledOperations(password.EndpointSignUp)` switches password sign-up off. Nobody can create an account; the app creates them itself.
- `auth.WithDBAuto(db)` names the SQL dialect from the driver, so the app passes the `*sql.DB` alone.
- `auth.WithIDs(newUUIDv7)` makes every user, identity and session id a UUIDv7 from the app's own generator.
- `auth.WithSQLTypes(auth.EnginePostgres, auth.SQLTypes{ID: "UUID"})` gives those ids the native `UUID` column type on Postgres.
- `auth.WithFetchMetadata()` refuses any mutation that the browser marks `Sec-Fetch-Site: cross-site` from an untrusted origin, before any work. Login CSRF itself (a cross-site sign-in) is refused by default once it would set a session cookie; the option adds the calls that sign nobody in, such as a reset request.
- `auth.WithMigrationLock(auth.LockConfig{Wait: 2 * time.Minute})` lets a start wait at most two minutes for another start's migrations, then fail with `auth.ErrLocked`. The lock stays the default kind, Postgres's transaction-level advisory lock, which works behind a connection pooler in transaction mode ([connection poolers](../../docs/concepts/connection-poolers.md)). `releaseJobLock` shows the shape of a lock of the app's own (`auth.LockConfig{Locker: ...}`).

## Run it

```sh
cd examples
PORT=8098 go run ./core-options
```

It creates `core-options.db` (SQLite) in the current directory, creates the tables, creates the demo account `alice@example.com`, and listens on the port (8081 without `PORT`). The log names the engine `WithDBAuto` found:

```text
2026/10/09 08:56:29 listening on http://localhost:8098 (engine sqlite)
```

Run the tests with `go test ./core-options`.

## Walkthrough

Sign-up is switched off. The route answers like a path that does not exist:

```sh
curl -s -i -X POST localhost:8098/auth/password/sign-up -H 'Origin: http://localhost:8098' \
  -d '{"identifier":"bob@example.com","password":"another long password"}'
```

```text
HTTP/1.1 404 Not Found
{"error":{"code":"auth.unknown_operation","message":"Not found."}}
```

A sign-in from another site, as a hidden form on an attacker's page would send it, is refused although it carries no cookie yet. The browser sets `Sec-Fetch-Site` and no script can change it:

```sh
curl -s -i -X POST localhost:8098/auth/password/sign-in -H 'Origin: https://evil.example' -H 'Sec-Fetch-Site: cross-site' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery staple"}'
```

```text
HTTP/1.1 403 Forbidden
{"error":{"code":"auth.origin_not_trusted","message":"This request came from a site that is not trusted."}}
```

The same sign-in from the app's own page passes, and the user id comes from the app's generator, a UUIDv7:

```sh
curl -s -c cookies.txt -X POST localhost:8098/auth/password/sign-in -H 'Origin: http://localhost:8098' -H 'Sec-Fetch-Site: same-origin' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery staple"}'
curl -s -b cookies.txt localhost:8098/me
```

```json
{"user":{"id":"01a11eb2-af40-7c96-b9d8-c359961a046c","name":"","image":""},"verificationRequired":false,"secondFactorRequired":false}
{"id":"01a11eb2-af40-7c96-b9d8-c359961a046c"}
```

A client that sends neither `Sec-Fetch-Site` nor `Origin` (curl, a native app) is unaffected. (With a foreign `Origin` and no header the sign-in is still refused, by the default sign-in check, because it would hand that site's visitor a session cookie.)

```sh
curl -s -X POST localhost:8098/auth/password/sign-in \
  -d '{"identifier":"alice@example.com","password":"correct horse battery staple"}'
```

```json
{"user":{"id":"01a11eb2-af40-7c96-b9d8-c359961a046c","name":"","image":""},"verificationRequired":false,"secondFactorRequired":false}
```

The Postgres tables with the UUID type, rendered without a database:

```sh
go run ./core-options sql | grep -E 'CREATE TABLE "auth_(user|password)"'
```

```sql
CREATE TABLE "auth_passwords" ("user_id" UUID NOT NULL, "hash" TEXT NOT NULL, "updated_at" TIMESTAMPTZ NOT NULL, PRIMARY KEY ("user_id"));
CREATE TABLE "auth_users" ("id" UUID NOT NULL, "name" TEXT NOT NULL DEFAULT '', "image" TEXT NOT NULL DEFAULT '', "created_at" TIMESTAMPTZ NOT NULL, "updated_at" TIMESTAMPTZ NOT NULL, "sessions_valid_after" TIMESTAMPTZ, PRIMARY KEY ("id"));
```

Without the override the same column is `id TEXT`. The password plugin's table follows because it declares its user id `auth.ColumnID` (`auth.SchemaDeclarer`).

## The code

The options, in `coreOptions`:

```go
auth.WithDBAuto(db),
auth.WithBaseURL(baseURL),
auth.WithIDs(newUUIDv7),
auth.WithDisabledOperations(password.EndpointSignUp),
auth.WithFetchMetadata(),
```

`newUUIDv7` is a dozen lines of `crypto/rand` and `time`: a 48-bit millisecond timestamp, then random bits, with the version and variant set (RFC 9562). It ignores the prefix the core passes (`usr`, `ses`, `idn`), because a `UUID` column stores nothing else. An error it returns fails the write that asked for the id.

With sign-up off, the app creates accounts itself, in one transaction: `a.CreateUser`, `a.CreateIdentity` with `Verified: true`, and the password plugin's `SetPassword`. `ensureAccount` treats `auth.ErrIdentityTaken` as "already there", so the program can restart on the same database.

`postgresMigrationSQL` builds a second `Auth` with `auth.WithDialect(sqlb.PostgresDialect{})` and `auth.WithSQLTypes`, and calls `a.MigrationSQL()`; no Postgres server is needed to read the DDL.

## What auth.New refuses

- `auth.WithDisabledOperations("password.signup")`, a misspelled id: `auth.ErrUnknownHookTarget`. Use the plugin's `Endpoint…` constant; a typo would otherwise leave the operation served.
- `auth.WithDBAuto(db)` on a database that is none of Postgres, MySQL and SQLite: `auth.ErrUnknownDialect`. A driver the library does not know by type is probed with up to three queries, bounded by `auth.DetectTimeout`; use `auth.WithDB(db, dialect)` when `auth.New` must run no query.
- `auth.WithSQLTypes("sqlserver", …)`: `auth.ErrEngineNotSupported`. It retypes columns, it does not add an engine.

From Go, the disabled operation's method (`passwords.SignUp`) returns `auth.ErrUnknownOperation`, the same refusal the route gives.

`main_test.go` runs `newApp` and `newHandler` behind an `httptest` TLS server on a temporary SQLite file and checks each behaviour above, plus the contrast: an `Auth` without `WithFetchMetadata` still refuses the cross-site sign-in (the default sign-in check) but answers a cross-site reset request, which the option refuses.

## What this used

- [`auth`](https://pkg.go.dev/github.com/ubgo/auth): `WithDisabledOperations`, `WithDBAuto`, `WithIDs`, `WithSQLTypes`, `SQLTypes`, `WithFetchMetadata`, `WithMigrationLock`, `LockConfig`, `Locker`, `WithDialect`, `MigrationSQL`, `CreateUser`, `CreateIdentity`, `Tx`
- [`plugin/password`](https://pkg.go.dev/github.com/ubgo/auth/plugin/password): `EndpointSignUp`, `SetPassword`
- Related: [invite-only](../invite-only) lets invited people sign up; [behind-proxy](../behind-proxy) covers client addresses and origins behind a proxy; [plugin-tables](../plugin-tables) writes a plugin's own typed migrations.
