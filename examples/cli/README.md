# The operator's command line: migrate and sweep

One binary that serves the app and also runs `auth migrate` and `auth sweep`. The library ships the command line as a package, `authcli`, not as a binary of its own, because only your app knows its plugin list, and the plugin list decides the migrations. Your `main` hands it the arguments after a word of your choosing.

## Run it

```sh
cd examples
go build -o myapp ./cli
./myapp auth migrate --dry-run
./myapp auth migrate
./myapp
```

The database is `cli.db` (SQLite) in the current directory. Unlike the other examples, the server does not migrate on start; it refuses to start until the schema is current. Run the tests with `go test ./cli`.

## Walkthrough

On an empty database the server refuses to start, and says what to run:

```sh
./myapp; echo "exit $?"
```

```text
2026/09/29 13:48:13 auth migrations are pending; run "auth migrate" first
exit 1
```

The dry run lists what would be applied and changes nothing:

```sh
./myapp auth migrate --dry-run
```

```text
pending  ubgo/auth                  table "auth_codes"
pending  ubgo/auth                  table "auth_delivery_outboxes"
pending  ubgo/auth                  table "auth_identities"
pending  ubgo/auth                  table "auth_rate_limits"
pending  ubgo/auth                  table "auth_sessions"
pending  ubgo/auth                  table "auth_sweep_runs"
pending  ubgo/auth                  table "auth_users"
pending  ubgo/auth                  table "auth_verifications"
pending  ubgo/auth/plugin/email     table "auth_users" column "primary_email"
pending  ubgo/auth/plugin/email     table "auth_users" column "email_verified_at"
pending  ubgo/auth/plugin/password  table "auth_passwords"
11 pending, 0 changed, 11 total
```

Apply them. A second run has nothing to do, so it is safe in every deploy:

```sh
./myapp auth migrate
./myapp auth migrate
```

```text
applied ubgo/auth: table "auth_codes"
applied ubgo/auth: table "auth_delivery_outboxes"
applied ubgo/auth: table "auth_identities"
applied ubgo/auth: table "auth_rate_limits"
applied ubgo/auth: table "auth_sessions"
applied ubgo/auth: table "auth_sweep_runs"
applied ubgo/auth: table "auth_users"
applied ubgo/auth: table "auth_verifications"
applied ubgo/auth/plugin/email: table "auth_users" column "primary_email"
applied ubgo/auth/plugin/email: table "auth_users" column "email_verified_at"
applied ubgo/auth/plugin/password: table "auth_passwords"
nothing to apply
```

What is still to do. A hand-written migration of a plugin still on `auth.Migrator` whose statements changed since it ran shows as `CHANGED`, and the command exits 1:

```sh
./myapp auth migrate status
```

```text
0 pending, 0 changed, 0 total
```

The schema as SQL for this engine, for a review or a DBA, without touching the database (first lines shown):

```sh
./myapp auth migrate sql | head -3
```

```text
CREATE TABLE "auth_codes" ("id" TEXT NOT NULL, "subject" TEXT NOT NULL, "purpose" TEXT NOT NULL, "code_hash" BLOB NOT NULL, "attempts" INTEGER NOT NULL DEFAULT 0, "expires_at" TIMESTAMP NOT NULL, "created_at" TIMESTAMP NOT NULL, "code_sealed" TEXT, PRIMARY KEY ("id"));
CREATE INDEX "authcode_subject_purpose" ON "auth_codes" ("subject", "purpose");
CREATE TABLE "auth_delivery_outboxes" ("id" TEXT NOT NULL, "payload" TEXT NOT NULL, "attempts" INTEGER NOT NULL, "next_attempt_at" TIMESTAMP NOT NULL, "created_at" TIMESTAMP NOT NULL, PRIMARY KEY ("id"));
```

The sweep deletes expired sessions, spent tokens and finished rate-limit windows, and prints how many rows it deleted per table. The library runs no background workers, so schedule this (cron, a Kubernetes CronJob, your job runner). On a fresh database there is nothing to delete:

```sh
./myapp auth sweep
```

```text
core.auth_codes	0
core.auth_sessions	0
core.auth_verifications	0
```

A typo is a usage error with exit code 2, so a script can tell it from a real failure (exit 1):

```sh
./myapp auth migrat; echo "exit $?"
```

```text
usage: auth sweep [--retention 168h] delete expired sessions, tokens and plugin rows
       auth migrate [--dry-run]    apply pending migrations
       auth migrate sql              print every migration as SQL, change nothing
       auth migrate status           list migrations and whether each is applied
       auth migrate orphans          list tables, columns and owners no plugin claims now

examples:
  myapp auth migrate status
  myapp auth migrate --dry-run
  myapp auth migrate sql > schema.sql
exit 2
```

Every command also prints `WARN auth: rate limits are counted per process; pass auth.WithRateStore when you run more than one instance` to stderr first (left out above). `auth.New` logs it whenever no rate store is configured, even for a command that never serves a request.

### Configuration from the environment, and `auth info`

`newAuth` reads the `AUTH_*` variables with `auth.EnvOptions(os.LookupEnv)` and appends them after its own defaults, so a set variable wins. It logs which ones are set (never a value, because `AUTH_SECRET` is one of them). `auth info` prints what `auth.New` settled, without a database, for a support request; the log lines go to stderr:

```sh
AUTH_BASE_URL=https://app.example.com AUTH_SESSION_IDLE=48h ./myapp auth info 2>/dev/null | head -6
```

```text
version              (devel)
engine               sqlite
base url             https://app.example.com
trusted origins      0
fresh window         10m0s
session              idle 48h0m0s, max 720h0m0s, refresh after 24h0m0s
```

A malformed value stops the binary before it does anything:

```sh
AUTH_SESSION_IDLE=7d ./myapp auth info; echo "exit $?"
```

```text
2026/10/09 16:05:30 auth: AUTH_SESSION_IDLE="7d" is not a positive duration such as 168h
exit 1
```

A rollback is the other way round: the deploy job migrated with a newer release, its check failed, and this release is started again on that database. The schema is not behind, so the server starts, and it says which owner the database is newer for. Played here by recording the higher generation a newer core would have written:

```sh
sqlite3 cli.db "UPDATE sqlb_migrations SET generation = 99 WHERE owner = 'ubgo/auth'"
go run ./cli 2>&1 | grep -v 'config AUTH_'
go run ./cli auth migrate status 2>/dev/null | tail -1
```

```text
2026/12/06 08:30:15 auth tables are newer than this release: [ubgo/auth/generation 99]
2026/12/06 08:30:15 listening on http://localhost:8081
0 pending, 0 changed, 0 total
```

`auth migrate status` lists only what this release would change, which is why the server asks `a.UnknownMigrations` itself.

## The code

The whole integration is one function in `main`; any other word, or no argument, starts the server:

```go
func command(ctx context.Context, a *auth.Auth, args []string, stdout, stderr io.Writer) (code int, handled bool) {
	if len(args) == 0 || args[0] != authCommand {
		return authcli.ExitOK, false
	}
	return authcli.Main(ctx, a, args[1:], stdout, stderr), true
}
```

The server checks the database against its declarations instead of migrating by itself, so with several instances the deploy job migrates once and an instance started against an old schema fails at once rather than at its first query:

```go
states, err := a.MigrationStatus(ctx)
for _, s := range states {
	if !s.Applied || s.Changed {
		return errPending
	}
}
```

After that check it reports a ledger a newer release wrote, and keeps serving; an app that must not run on a newer schema returns an error there instead:

```go
newer, err := a.UnknownMigrations(ctx)
if err != nil {
	return nil, err
}
if len(newer) > 0 {
	log.Printf("auth tables are newer than this release: %v", newer)
}
```

`TestCLI_ReportsMigrationsOfANewerRelease` plays that rollback. `main_test.go` runs the command line the way `main` does: the server refusing an empty database, a dry run that applies nothing, migrate twice, status, the SQL print, the usage exit code, the environment read back from `auth info --json` (and the error for a malformed duration), and a sweep from an instance whose clock is two months later that deletes the expired session a sign-up created.

## What this used

- [`authcli`](https://pkg.go.dev/github.com/ubgo/auth/authcli): `Main`, `ExitOK`, `ExitFailed`, `ExitUsage`, and `auth migrate orphans` for tables and columns no plugin owns any more.
- [`github.com/ubgo/auth`](https://pkg.go.dev/github.com/ubgo/auth): `a.MigrationStatus`, `a.UnknownMigrations`, `a.Migrate`, `a.MigrationSQL`, `a.Sweep`, `EnvOptions`, `EnvVars`
- [`authcli`](https://pkg.go.dev/github.com/ubgo/auth/authcli) `auth info` and its JSON form, `authcli.Info`
- Several instances sharing rate limits: [multi-instance](../multi-instance).
