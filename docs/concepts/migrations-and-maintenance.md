# Migrations and maintenance

The library declares its tables, the core's and each plugin's, and hands them to `sqlb/contrib/migrate`'s auto mode, which creates them, adds what a newer release declares and keeps one ledger of what it did; the scheduling of the sweep that deletes what expired, and of the maintenance jobs some plugins have, is left to you. This page explains `Migrate`, how an application that migrates its own modules with auto mode takes auth onto its one ledger, how a database the numbered releases migrated switches, the operator's commands, the sweep, `Maintain`, and how upgrades of the library reach your database.

## Before you start

- [Databases](databases.md): the engines and the handle `Migrate` works on.
- The example is [`examples/cli`](../../examples/cli): one binary that serves the app and runs `myapp auth migrate` and `myapp auth sweep`.

## Step 1 — Apply migrations

`a.Migrate(ctx)` is one `migrate.Auto` call over every table this configuration declares: it compares each owner's declarations with the database, makes what is missing (a table, a column, an index), records each change in the ledger, and returns one label per change. Run it at start-up, as most examples do, or from a deploy step with `authcli`. A second run finds nothing to do, so it is safe in every deploy.

<!-- ds:block id=core-migrate-p4m2kwpk -->
**Auth.Migrate** · [`migrate.go:182-201`](../../migrate.go#L182-L201)

```go
func (a *Auth) Migrate(ctx context.Context) ([]string, error) {
	cfg, cs, err := a.autoArgs()
	if err != nil {
		return nil, err
	}
	res, err := migrate.Auto(ctx, a.db, cfg, cs...)
	done := make([]string, 0, len(res.Applied))
	for _, c := range res.Applied {
		done = append(done, c.Owner+": "+c.Object)
	}
	switch {
	case errors.Is(err, migrate.ErrLocked):
		// The lock not got in time is auth's ErrLocked too, as it was
		// before auto mode, so a caller that tests for it keeps working.
		return done, fmt.Errorf("auth: migrate: %w: %w", ErrLocked, err)
	case err != nil:
		return done, fmt.Errorf("auth: migrate: %w", err)
	}
	return done, nil
}
```
<!-- /ds:block hash=5fc710 -->

```text
2026/12/06 09:48:00 migrated ubgo/auth: table "auth_codes"
2026/12/06 09:48:00 migrated ubgo/auth: table "auth_identities"
2026/12/06 09:48:00 migrated ubgo/auth: table "auth_sessions"
2026/12/06 09:48:00 migrated ubgo/auth: table "auth_users"
2026/12/06 09:48:00 migrated ubgo/auth/plugin/email: table "auth_users" column "primary_email"
2026/12/06 09:48:00 migrated ubgo/auth/plugin/password: table "auth_passwords"
```

Each owner is a name in the ledger: the core is `ubgo/auth`, each plugin with tables or columns `ubgo/auth/plugin/<name>`, and under `auth.WithTablePrefix("billing_")` both end in `@billing_`, so two prefixed instances in one database never share ledger rows. A plugin's columns on `auth_users` are its extension of the core's table (`Contribution.Extend`), recorded under the plugin. The ledger is the table `sqlb_migrations` (under the table prefix), [`auth.WithMigrationLedger`](ds:block?id=opt-withmigrationledger-5kw8qz3n) names another.

Two instances starting at once do not race: a cross-process lock serializes them. On Postgres and SQLite it is under the name every earlier release took, `ubgo_auth_migrate`, so a release still on numbered migrations and this one exclude each other during a rolling deploy. On Postgres it is the transaction-level advisory lock [`pg_advisory_xact_lock`](ds:block?id=core-postgresxactlock-4k8nds3w), taken as the first statement of every transaction `Migrate` opens and ended by the server with that transaction, so it works behind a connection pooler in transaction mode as well as directly ([connection poolers](connection-poolers.md)); an instance that finds it held waits between single tries with nothing open. On MySQL it is a named lock held for the whole run, waited for a minute when the context has no deadline; MySQL's lock names belong to the server, so the default is the ledger's lock in the connection's own database (contrib/migrate's per-database `GET_LOCK`), and two databases on one server never wait on each other. The old server-wide name `ubgo_auth_migrate` is taken beside it only on a database that has the old ledger, `auth_migrations`, which is where a numbered release could still start. A name given with `WithMigrationLock` is taken as it is, server-wide. On SQLite it is a lock row in the table `ubgo_auth_migrate_lock`, which a start waits on until its context ends or the row is fifteen minutes old (a process killed while holding it). [Choose the locks](#choose-the-locks) for another kind, a wait, or a lock of your own. On Postgres and SQLite each change and its ledger row commit together, in a transaction of their own; MySQL commits every DDL statement by itself, so a failure part-way leaves earlier changes applied and recorded and the error names the change that failed.

What auto mode makes on each engine: every kind of change on Postgres, SQLite and MySQL (`contrib/migrate` v0.1.12 and later; SQLite by rebuilding the table where it has no `ALTER`), with one exception: a `UNIQUE` constraint written inside `CREATE TABLE` added to a MySQL table that exists, which is refused with `migrate.ErrNotInPhase1` before anything changes (declare it as a unique index instead). auth's own history needs none of that: it is tables created, columns and indexes added and rows copied.

Check: `myapp auth migrate status` prints `0 pending, 0 changed`; running `Migrate` again returns an empty list.

## Step 2 — One ledger for the whole application

An application that already migrates its own modules with `contrib/migrate`'s auto mode does not call `a.Migrate`: it passes auth's owners into its own `migrate.Auto` call, so every table of the database is on one ledger, under one lock, behind one status gate. [`a.Contributions()`](ds:block?id=core-contributions-h3k9wq4z) returns the core's contribution and one per plugin with tables or columns, and [`a.MigrateConfig()`](ds:block?id=core-migrateconfig-6vq2nw8d) the configuration `Migrate` would use, whose `Legacy` entries the application copies into its own `Config` so a database the numbered releases migrated switches (Step 3):

<!-- ds:block id=oneledger-migrateall-3kq8wn5d -->
**migrateAll** · [`examples/one-ledger/main.go:109-130`](../../examples/one-ledger/main.go#L109-L130)

```go
func migrateAll(ctx context.Context, db *sql.DB, a *auth.Auth) error {
	authCfg, err := a.MigrateConfig()
	if err != nil {
		return err
	}
	authOwners, err := a.Contributions()
	if err != nil {
		return err
	}
	cfg := migrate.Config{
		Dialect: sqlb.SQLiteDialect{},
		Ledger:  migrate.LedgerConfig{Table: appLedger, Lock: migrate.LockConfig{Name: appLock}},
		Legacy:  authCfg.Legacy,
	}
	res, err := migrate.Auto(ctx, db, cfg, append([]migrate.Contribution{shopContribution()}, authOwners...)...)
	for _, c := range res.Applied {
		if c.Script != nil {
			log.Printf("migrated %s: %s", c.Owner, c.Object)
		}
	}
	return err
}
```
<!-- /ds:block hash=576ff8 -->

When the application's ledger has another name than `sqlb_migrations`, pass it to auth as well, `auth.WithMigrationLedger("app_schema")`, so `CheckSchema`, `RequireSchema`, `MigrationStatus`, `UnknownMigrations` and `Orphans` read the ledger the application's `Auto` writes. The lock is the application's own (its `Config.Ledger.Lock`); `auth.WithMigrationLock` applies only to `a.Migrate`.

The whole program is [`examples/one-ledger`](../../examples/one-ledger). Check: `go run ./one-ledger` twice from `examples/` creates everything once and prints `schema ok` both times; `TestSwitch_OneAutoForTheWholeApplication` in the integration suite runs the same call on SQLite, Postgres and MySQL: the application's module is on its ledger, auth's tables were made by the last numbered release, the one `Auto` adopts every old row and changes nothing, a second start writes nothing, and auth's status and checks on the application's ledger find nothing pending.

## Step 3 — Switch a database the numbered releases migrated

Every release up to v0.1.15 migrated with numbered migrations recorded in its own ledger, `auth_migrations` (under the table prefix or its `RenameTable` name). The first start of a release on auto mode adopts that ledger owner by owner before it changes anything: each row is checked against the migration exactly as the release ran it, kept frozen in the library for that purpose ([`a.Migrations()`](ds:block?id=core-migrations-legacy-4q8xnw2k)), and recorded in the central ledger as already done, so nothing runs again. [`a.LegacyLedgers()`](ds:block?id=core-legacyledgers-p8x3vk2q) is the list of those adoptions, one per owner; `MigrateConfig` puts it in `Config.Legacy`.

- A row whose checksum is not the one the migration had when it ran stops the start with `auth.ErrChecksumMismatch`, naming the row, and nothing of its owner is adopted: the database was migrated by a configuration that wrote other statements (other column types through `WithSQLTypes`, other table names), and the configuration must be put back.
- A row of a configuration the app no longer has (an identity index of a uniqueness mode it changed, a column a plugin no longer adds, a plugin it removed) is left in the old table and judged by nobody: what it made is either declared now or left in place for `orphans` to report.
- A data step inside a numbered migration (the organization plugin's two `UPDATE`s, the terms plugin's backfill) is a `migrate.Once(...).IsMigration(name)` step now: a database that ran the migration records the step without running it, an older or a fresh one runs it.
- A third-party plugin still on `auth.Migrator` keeps its migrations: they run in auto mode as its owner's hand-written migrations, and its old rows are adopted as they are.

The old table is never written again and may be dropped once every instance runs a release on auto mode. Switching from the last numbered release changes nothing in the schema on any engine but the names: every table, index and constraint is renamed in place to the name the naming convention gives it ([Step 9](#step-9--upgrade-the-library)). A database still on an older numbered release gets the indexes the later releases added (`authsession_previous_token_hash`, the API key and audit indexes, the agent auth enrollment index) as ordinary index additions, on every engine.

Check: before its first start, `myapp auth migrate --dry-run` with the new binary lists nothing but the renames to the naming convention (Step 9) on a database the last numbered release migrated: the rows the start will adopt count as applied, the organization and terms plugins' data steps (`statement "invite_status_accepted"`, `statement "backfill_acceptance_history"`) among them, so `RequireSchema` and `myapp auth migrate check` pass as a status gate before the first start. `TestSwitch_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged` (and its `SwitchA`, `SwitchB` variants for every built-in plugin and option) builds that database on each engine, plain and prefixed, and requires nothing pending before the first start (`MigrationStatus`, `RequireSchema`, `migrate.Check`), every row adopted, no change, no finding and a silent second start; `TestDDL_DefaultIsByteIdentical` pins the frozen history byte for byte to the SQL the numbered releases printed.

## Step 4 — Status, and a database a newer release migrated

[`a.MigrationStatus(ctx)`](ds:block?id=core-migrationstatus-um9ygmfn) compares the database with the declarations without changing anything (`migrate.Inspect`): every pending change, and every recorded hand-written migration (a plugin still on `Migrator`) whose statements changed since it ran, which auto mode reports and leaves as it ran.

<!-- ds:block id=core-migrationstate-49ja73xz -->
**MigrationState** · [`migrate.go:224-236`](../../migrate.go#L224-L236)

```go
type MigrationState struct {
	Owner string
	// Name is the object a pending change makes ("table \"auth_users\" column
	// \"x\""), or the name of a recorded migration.
	Name string
	// Applied is false for a pending change and true for a recorded
	// migration.
	Applied bool
	// Changed is true for a recorded hand-written migration whose script
	// differs from the one this release lists; auto mode reports it and
	// leaves it as it ran.
	Changed bool
}
```
<!-- /ds:block hash=a3abdf -->

<!-- ds:block id=core-errchecksum-brj9fryp -->
**ErrChecksumMismatch** · [`migrate.go:68`](../../migrate.go#L68-L68)

```go
	ErrChecksumMismatch   = errors.New("auth: a migration changed after it was applied")
```
<!-- /ds:block hash=9c6fab -->

A database a newer release migrated is told by its generation: every owner states one (the core's is `auth.CoreGeneration`, each plugin's its `PluginSchema.Generation`), raised with every change to its tables, and the ledger records it. A release older than the database changes nothing for that owner, and starts when every newer change only adds (contrib/migrate's `NewerRefuseBreaking`), so a rollback across additive changes works. [`a.UnknownMigrations(ctx)`](ds:block?id=core-unknownmigrations-fd9xwjf6) names what the code was never written for, as `owner/generation N` for a newer generation and `owner/name` for a migration a ledger records and this release does not list, sorted, and changes nothing (no lock; a missing ledger is an empty list, not a table created). Rows of a former configuration are never taken for a newer release. An app that runs its older release on a newer database on purpose uses it to report what the newer release added.

The cli example calls it at start, after it has refused a schema that is behind, and keeps serving:

<!-- ds:block id=cli-reportnewerschema-6p3wk8zd -->
**reportNewerSchema** · [`examples/cli/main.go:155-164`](../../examples/cli/main.go#L155-L164)

```go
func reportNewerSchema(ctx context.Context, a *auth.Auth) ([]string, error) {
	newer, err := a.UnknownMigrations(ctx)
	if err != nil {
		return nil, err
	}
	if len(newer) > 0 {
		log.Printf("auth tables are newer than this release: %v", newer)
	}
	return newer, nil
}
```
<!-- /ds:block hash=1806e4 -->

Check: `TestCLI_ReportsMigrationsOfANewerRelease` in [examples/cli](../../examples/cli) records a higher generation of the core, as a newer release would: the server may still start, the call returns `ubgo/auth/generation 99`, and `auth migrate` has nothing to apply. `TestUnknownMigrations_NamesWhatANewerReleaseWrote` and `TestUnknownMigrations_NamesANewerGeneration` in the integration suite pin the rules above on every engine.

## Step 5 — Give the operator the commands

`authcli` is a package, not a binary, because only your app knows its plugin list and the plugin list decides the tables. Your `main` hands it the arguments after a word of your choosing:

```go
if len(os.Args) > 1 && os.Args[1] == "auth" {
	os.Exit(authcli.Main(ctx, a, os.Args[2:], os.Stdout, os.Stderr))
}
```

| Command | Does | Changes the database |
| --- | --- | --- |
| `myapp auth migrate` | brings the database to the declared tables, prints each change | yes |
| `myapp auth migrate --dry-run` | lists the pending changes and any changed migration | no |
| `myapp auth migrate status` | the same list, with `0 pending, 0 changed` on a current database | no |
| `myapp auth migrate sql` | the script that creates every table on an empty database, for review or another tool | no |
| `myapp auth migrate orphans` | tables, columns and owners no registered plugin claims | no |
| `myapp auth migrate check` | fails (exit 1) unless the database holds every table and column the code needs and nothing is pending; `schema ok` otherwise | no |
| `myapp auth sweep [--retention 168h]` | deletes expired rows (delivery outbox rows past the retention among them); with `auth.WithDeliveryOutbox`, then sends the outbox's due messages and prints `outbox.sent` and `outbox.failed` | yes |
| `myapp auth maintain [--dry-run]` | runs every plugin's scheduled job (`plugin/stale`'s mail to dormant accounts and, if turned on, their deletion; `plugin/webhook`'s retries of failed sends) and prints its counters; `--dry-run` counts and changes nothing | yes, without `--dry-run` |
| `myapp auth info [--json]` | version, engine, plugins, routes, migrations, lifetimes, for a support request | no |

```text
pending  ubgo/auth                  table "auth_codes"
pending  ubgo/auth                  table "auth_identities"
pending  ubgo/auth                  table "auth_sessions"
pending  ubgo/auth                  table "auth_users"
pending  ubgo/auth/plugin/email     table "auth_users" column "primary_email"
pending  ubgo/auth/plugin/password  table "auth_passwords"
6 pending, 0 changed, 6 total
```

Exit codes are [0](ds:block?id=exitok-gnrts3ej) for success, [1](ds:block?id=exitfailed-ssu2cn9e) for a command that ran and failed (the reason is on stderr) and [2](ds:block?id=exitusage-d43sp75x) for a usage error, so a script can tell them apart. The example's server refuses to start while changes are pending, which is the strict choice for a deployment with a separate migrate step:

```text
2026/09/29 13:48:13 auth migrations are pending; run "auth migrate" first
exit 1
```

The schema check goes further than the ledger: `a.CheckSchema(ctx)` lists the pending changes and changed migrations, and compares the tables and columns every owner declares with what the database's catalogue reports, so a column dropped by hand is found and is the one change `Migrate` would make. `a.RequireSchema(ctx)` is the start-up form: an app calls it after `auth.New` and before serving, and a deploy that forgot to migrate fails to start with `auth.ErrSchemaBehind` naming what is missing, instead of failing its users one request at a time. `myapp auth migrate check` is the same for a deploy script: `myapp auth migrate check && myapp serve`.

<!-- ds:block id=core-requireschema-2tk9vp7m -->
**Auth.RequireSchema** · [`schemacheck.go:132-141`](../../schemacheck.go#L132-L141)

```go
func (a *Auth) RequireSchema(ctx context.Context) error {
	r, err := a.CheckSchema(ctx)
	if err != nil {
		return err
	}
	if r.OK() {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrSchemaBehind, strings.TrimPrefix(r.Error(), ErrSchemaBehind.Error()+": "))
}
```
<!-- /ds:block hash=d4bddf -->

<!-- ds:block id=core-schemareport-6vm3kq8t -->
**SchemaReport** · [`schemacheck.go:21-34`](../../schemacheck.go#L21-L34)

```go
type SchemaReport struct {
	// PendingMigrations are the changes Migrate would make, as
	// "owner/object", in the order it would make them.
	PendingMigrations []string
	// ChangedMigrations are recorded hand-written migrations (a plugin still
	// on Migrator) whose statements changed since they ran; auto mode
	// reports them and leaves them as they ran.
	ChangedMigrations []string
	// MissingTables are declared tables the database lacks.
	MissingTables []string
	// MissingColumns are "table.column" pairs the migrations create that the
	// database lacks, on tables that exist.
	MissingColumns []string
}
```
<!-- /ds:block hash=158493 -->

Check: `myapp auth migrate --dry-run` on production before a deploy shows exactly what the deploy will apply, and `myapp auth migrate check` exits 1 until it has.

## Step 6 — Review the SQL, or apply it with your own tool

`a.MigrationSQL()` and `myapp auth migrate sql` print, in the engine's dialect, the script that creates every declared table on an empty database, in the order auto mode creates them (`migrate.Install`), then the migrations of any plugin still on `Migrator`. A team that applies schema changes through its own tool reviews or imports it; the ledger is then not written, and a later `Migrate` finds the tables as declared and records them without changing them. A database that already has tables is brought to its declarations by `Migrate`, which plans against what it finds; `migrate --dry-run` lists that plan.

<!-- ds:block id=core-migrationsql-8w4m33nv -->
**Auth.MigrationSQL** · [`migrate.go:112-138`](../../migrate.go#L112-L138)

```go
func (a *Auth) MigrationSQL() (string, error) {
	cs, err := a.Contributions()
	if err != nil {
		return "", err
	}
	script, err := migrate.Install(cs...)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, st := range script {
		b.WriteString(st.SQL)
		b.WriteString(";\n")
	}
	// A plugin still on Migrator has hand-written migrations, which Install
	// does not render; auto mode runs them as they are.
	for _, c := range cs {
		for _, m := range c.Migrations {
			fmt.Fprintf(&b, "\n-- %s %s\n", c.Owner, m.Name)
			for _, st := range m.Script {
				b.WriteString(st.SQL)
				b.WriteString(";\n")
			}
		}
	}
	return b.String(), nil
}
```
<!-- /ds:block hash=317d55 -->

It needs no database: `auth.WithDialect` names the engine, so CI can print the Postgres script from a build that never reaches a server. `examples/core-options` does exactly that, with the column types it overrides:

<!-- ds:block id=postgresmigrationsql-3nd8kq5v -->
**postgresMigrationSQL** · [`examples/core-options/main.go:243-256`](../../examples/core-options/main.go#L243-L256)

```go
func postgresMigrationSQL() (string, error) {
	a, err := auth.New(
		auth.WithDialect(sqlb.PostgresDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithSQLTypes(auth.EnginePostgres, postgresTypes),
		auth.WithIDs(newUUIDv7),
		auth.WithPlugins(email.New(email.Login(), email.Recover(), email.WithMailer(logMailer{})), password.New()),
	)
	if err != nil {
		return "", err
	}
	defer a.Close()
	return a.MigrationSQL()
}
```
<!-- /ds:block hash=e3d9fe -->

```sh
go run ./core-options sql | grep -E 'CREATE TABLE "auth_(user|password)"'
```

```sql
CREATE TABLE "auth_passwords" ("user_id" UUID NOT NULL, "hash" TEXT NOT NULL, "updated_at" TIMESTAMPTZ NOT NULL, PRIMARY KEY ("user_id"));
CREATE TABLE "auth_users" ("id" UUID NOT NULL, "name" TEXT NOT NULL DEFAULT '', "image" TEXT NOT NULL DEFAULT '', "created_at" TIMESTAMPTZ NOT NULL, "updated_at" TIMESTAMPTZ NOT NULL, "sessions_valid_after" TIMESTAMPTZ, PRIMARY KEY ("id"));
```

Check: the script creates every table of `migrate status`'s list on an empty database; `TestSQLTypes` in `examples/core-options` reads the same script, and `TestDDL_DefaultIsByteIdentical` pins it per engine in `integration/testdata/ddl/auto`.

## Step 7 — Find what a removed plugin left

Removing a plugin from the list removes its routes and its declarations, but not its tables, its columns on `auth_users` or its ledger rows: the library never drops user data because configuration changed. `myapp auth migrate orphans` lists them, by kind (`owner`, `table`, `column`) and name, and you decide what to drop. Owners are read from the central ledger and, while it is there, from the old `auth_migrations`.

<!-- ds:block id=core-orphan-5rmbmqxz -->
**Orphan** · [`orphans.go:34-37`](../../orphans.go#L34-L37)

```go
type Orphan struct {
	Kind OrphanKind
	Name string
}
```
<!-- /ds:block hash=563d8f -->

Under `auth.WithTablePrefix` the library's tables carry the prefix, so a removed plugin's table is reported when it carries the prefix too (`billing_auth_accounts`); a table that plugin had been given with `auth.RenameTable` cannot be told from the app's own and is not reported.

<!-- ds:block id=core-orphans-fmffsrbr lines=1-8 -->
**Auth.Orphans** · [`orphans.go:51-58`](../../orphans.go#L51-L58)

```go
func (a *Auth) Orphans(ctx context.Context) ([]Orphan, error) {
	if a.db == nil {
		return nil, ErrNoDatabase
	}
	owners := map[string]bool{CorePluginName: true}
	// By real name, since the catalogue reports real names.
	tables := map[string]bool{}
	for _, t := range a.declaredTables() {
```
<!-- /ds:block hash=de5e0e -->

Check: remove a plugin, run `orphans`, and its table and ledger owner appear; add it back and the list is empty.

## Step 8 — Schedule the sweep

Expired sessions, spent or expired tokens older than the retention, expired codes and finished rate-limit windows are useless rows. `a.Sweep(ctx, retention)` deletes them and reports how many per table (a verification store outside the database, `auth.WithVerificationStore`, reports 0: its records expire by themselves); each plugin with rows of its own (phone codes, organization invitations) adds its own count. The default retention is [seven days](ds:block?id=defaultsweepretention-shqfpbr3), because a support person may want to see that a reset link was used and when. The library runs no background workers, so schedule the sweep — cron, a Kubernetes CronJob, your job runner — daily is plenty; it is idempotent and safe from several instances at once.

The result keys name each table by its label (`core.auth_sessions`) whatever its real name under `auth.WithTablePrefix` or `auth.RenameTable`, so an app that reads them sees the same keys in every deployment.

<!-- ds:block id=core-sweep-mvcuuk6r lines=1-8 -->
**Auth.Sweep** · [`sweep.go:48-55`](../../sweep.go#L48-L55)

```go
func (a *Auth) Sweep(ctx context.Context, retention time.Duration) (SweepResult, error) {
	if a.db == nil {
		return nil, ErrNoDatabase
	}
	now := a.now()
	cutoff := now.Add(-retention)
	out := SweepResult{}
	d := a.cfg.Dialect
```
<!-- /ds:block hash=1dac14 -->

```text
core.auth_codes	0
core.auth_sessions	0
core.auth_verifications	0
```

Check: after a day with sign-ins and a few expired sessions, `myapp auth sweep` prints a non-zero `core.auth_sessions`.

### Once a day, whichever process looks

An app without cron (a single binary, several copies of it behind a load balancer) wants the sweep to run once a day whichever copy looks first, and to know when it last ran. [`auth.WithSweepSchedule()`](ds:block?id=opt-withsweepschedule-7n4kx2qm) keeps the last run in the one-row table `auth_sweep_runs`, and `a.SweepIfDue(ctx, every, retention)` runs `Sweep` when the last run was `every` ago or longer, or never, and records it:

<!-- ds:block id=membersonly-sweeponce-9q3tk6wm -->
**sweepOnce** · [`examples/members-only/main.go:223-225`](../../examples/members-only/main.go#L223-L225)

```go
func sweepOnce(ctx context.Context, a *auth.Auth) (auth.SweepOutcome, error) {
	return a.SweepIfDue(ctx, sweepEvery, auth.DefaultSweepRetention)
}
```
<!-- /ds:block hash=442236 -->

Call it from your own loop, at any interval shorter than `every`; the library still starts no timer. The [`SweepOutcome`](ds:block?id=core-sweepoutcome-3v9tq6wd) says whether this call ran (`Ran`), when the sweep last ran (`LastRanAt`: now, or the recorded time), and what it deleted (`Deleted`, `Total()`), under `auth.WithSweepLock`'s `LockTimeoutSkip`, whether it skipped because another process held the lock (`Skipped`), and under `auth.WithSweepTimeout`, whether the run stopped at its limit (`TimedOut`).

- The decision and the run happen under a lock: of several callers at once exactly one sweeps and the others find it done. Within a process it is a mutex; across processes the sweep lock, under a name of its own so a sweep never makes a deployment's `Migrate` wait. On Postgres it is `pg_advisory_xact_lock` in a transaction of the sweep's own, which reads the last run, stays open while `Sweep` runs on other connections, and records the run before it commits, so it works behind a connection pooler in transaction mode and ends the moment a killed process's connection does; a caller that finds it held tries again in short transactions with nothing open between tries; on MySQL it is `GET_LOCK`. The lock holds a connection of its own for the run, so the pool needs a second one for the sweep itself. On SQLite there is no cross-process lock, as for `Migrate`: two processes on one file may both sweep, which is harmless, since `Sweep` is idempotent. On MySQL a caller that has waited a minute for another process's sweep gives up with an error and looks again at its next turn. [`auth.WithSweepLock`](ds:block?id=opt-withsweeplock-2d7kfm9s) changes the wait and can make a caller skip instead of failing (below).
- The run is recorded only after `Sweep` succeeded. A failed sweep leaves the last run as it was, and the next call tries again. `Deleted` then holds what the run deleted before it stopped.
- A run has no time limit of its own unless you give it one: [`auth.WithSweepTimeout(d)`](ds:block?id=opt-withsweeptimeout-8r4mz2tj) stops each run that `SweepIfDue` starts after `d`, so a statement stuck on a lock gives the run's connections and the sweep's lock back instead of holding them until the process ends. Such a run returns an error wrapping [`auth.ErrSweepTimeout`](ds:block?id=core-errsweeptimeout-6k3pw9vd) with `TimedOut` set in the outcome, so a log can tell "slow" (time out a few runs in a row, then look) from "broken" (any other error). The caller's own context ending first is the caller's error, not a timeout. Pick a limit far above a normal run and below your loop's interval; a timed-out run is not recorded, so the next look runs it again. Default 0: no limit.
- [`auth.DefaultSweepEvery`](ds:block?id=core-defaultsweepevery-5h2wq8nc) is once a day, the interval most apps pass as `every`.
- An `every` of zero or less is always due. The time is the library's clock (`auth.WithClock` in tests).
- Without the option `SweepIfDue` answers [`auth.ErrSweepScheduleOff`](ds:block?id=core-sweepifdue-8k3wm5tq) and the table, which `Migrate` creates for every app so the option can be turned on later with no schema change, stays empty: an app that sweeps from cron needs neither.

### Choose the locks

The default needs no option: on Postgres the transaction-level lock for both `Migrate` and `SweepIfDue`, waiting until the context ends; on MySQL `GET_LOCK` for a minute; on SQLite none. [`auth.WithMigrationLock`](ds:block?id=opt-withmigrationlock-6r8vbx4n) and [`auth.WithSweepLock`](ds:block?id=opt-withsweeplock-2d7kfm9s) each take an [`auth.LockConfig`](ds:block?id=core-lockconfig-8m3dkt6x):

| Field | Meaning | Default |
|---|---|---|
| `Kind` | [`auth.LockKind`](ds:block?id=core-lockkind-q7w2zn4c): `LockTransaction`, `LockSession` (the session lock of v0.1.11 and earlier, for a direct connection only) or `LockNone` (the app serializes its own way) | `LockTransaction` |
| `Locker` | a lock of the app's own, used instead of a built-in one: an [`auth.Locker`](ds:block?id=core-locker-6t4rbw8n) is held for the whole run, an [`auth.TxLocker`](ds:block?id=core-txlocker-9c2fyh5m) is taken inside the transaction that does the work | none |
| `Name` | the lock's name: on Postgres the key through `auth.AdvisoryKey`, on MySQL `GET_LOCK`'s name | `ubgo_auth_migrate`, `ubgo_auth_sweep` |
| `Wait` | how long to wait for another process's lock; `auth.LockNoWait` tries once | Postgres until the context ends, MySQL 60 seconds |
| `OnTimeout` | [`auth.LockTimeout`](ds:block?id=core-locktimeout-5hc8vr2e): `LockTimeoutFail` (an error wrapping [`auth.ErrLocked`](ds:block?id=core-errlocked-2v6pxk9h)) or, for the sweep only, `LockTimeoutSkip` (`SweepOutcome.Skipped`, no error) | `LockTimeoutFail` |

| Kind | Postgres | MySQL | SQLite |
|---|---|---|---|
| `LockTransaction` | `pg_advisory_xact_lock` inside each transaction | `GET_LOCK` for the whole run | none |
| `LockSession` | `pg_advisory_lock` for the whole run; direct connections only | `GET_LOCK` for the whole run | none |
| `LockNone` | none | none | none |

A start that waits at most two minutes for another start's migrations, then fails with `auth.ErrLocked` (from `examples/core-options`):

<!-- ds:block id=coreoptions-migrationlock-7j3xq9vd -->
**migrationLock** · [`examples/core-options/main.go:162-164`](../../examples/core-options/main.go#L162-L164)

```go
func migrationLock() auth.Option {
	return auth.WithMigrationLock(auth.LockConfig{Wait: 2 * time.Minute})
}
```
<!-- /ds:block hash=6892d5 -->

Several copies where one that finds another sweeping skips its turn instead of waiting (from `examples/members-only`):

<!-- ds:block id=membersonly-sweeplock-4w9kq2xd -->
**sweepLock** · [`examples/members-only/main.go:191-193`](../../examples/members-only/main.go#L191-L193)

```go
func sweepLock() auth.Option {
	return auth.WithSweepLock(auth.LockConfig{Wait: auth.LockNoWait, OnTimeout: auth.LockTimeoutSkip})
}
```
<!-- /ds:block hash=4b5301 -->

A lock of the app's own is any type with `Lock` and `Unlock`; one that also has `TryLockTx(ctx, sqlb.DBTX) (bool, error)` and `TxWait() time.Duration` is taken inside each transaction instead: the library tries it once as the transaction's first statement, rolls the transaction back at once when it is held, and tries again in a new transaction until `TxWait` has passed (zero: until the context ends; `auth.LockNoWait`: once). On Postgres a `Lock` of your own should wait the same way, between single tries, never inside one blocked statement: a blocked statement holds a snapshot that a concurrent index build under the lock waits for. Its method sets are the ones of `sqlb/contrib/migrate`'s `Locker` and `TxLocker`, so one type can serve both libraries:

<!-- ds:block id=coreoptions-releasejoblock-5m8wz2kc -->
**releaseJobLock** · [`examples/core-options/main.go:175-184`](../../examples/core-options/main.go#L175-L184)

```go
type releaseJobLock struct{}

// Lock takes the lease; the release job already holds it.
func (releaseJobLock) Lock(context.Context, *sql.Conn) error { return nil }

// Unlock gives the lease back.
func (releaseJobLock) Unlock(context.Context, *sql.Conn) error { return nil }

// releaseJobLock is an auth.Locker; the compiler checks it here.
var _ auth.Locker = releaseJobLock{}
```
<!-- /ds:block hash=5fc475 -->

`New` refuses `LockTimeoutSkip` on the migration lock (a start that skipped its migrations would run on a schema it was not written for), an unknown kind or timeout, and `WithSweepLock` without `WithSweepSchedule`. The built-in locks are exported for a custom lock to wrap: [`auth.PostgresXactLock`](ds:block?id=core-postgresxactlock-4k8nds3w), [`auth.PostgresAdvisoryLock`](ds:block?id=core-postgresadvisorylock-7w5ejq2r) and [`auth.MySQLNamedLock`](ds:block?id=core-mysqlnamedlock-3p9gzc6v), each with its `Wait`. What each choice means behind a pooler, with long migrations, timeouts, two starts at once and a process killed mid-migration, is on [connection poolers](connection-poolers.md).

#### Your own start-up work: LockedTx

`Migrate` and the sweep are not the only work every copy of an app runs at start: an app seeds its first account, a plugin brings the first owners in ([organization › Step 21](../plugins/organization.md#step-21--bring-the-first-owners-in-at-start)). Two copies doing that at once on a new database both find nothing and both insert, and the second fails on a unique index. [`a.LockedTx(ctx, auth.LockConfig{Name: "..."}, fn)`](ds:block?id=core-lockedtx-6p3wk8zn) runs `fn` in one transaction, like `a.Tx`, while a cross-process lock under that name is held, so the copies take turns and each sees what the one before it committed:

| Engine | The default lock (`LockTransaction`) |
|---|---|
| Postgres | `pg_try_advisory_xact_lock` under `auth.AdvisoryKey(Name)` as the transaction's first statement, ended by the server with the transaction, so it works behind a connection pooler in transaction mode; a copy that finds it held waits between single tries with nothing open |
| MySQL | `GET_LOCK` on a connection pinned for the run, qualified by the connection's database (two databases on one server never wait on each other), taken before the transaction begins and released after it ends |
| SQLite | the database's write lock, taken by a `DELETE` that matches no row of the migration ledger as the transaction's first statement; a try still locked after the connection's `busy_timeout` is rolled back and tried again |

`Name` is required; `Wait`, `Kind` (`LockSession`, `LockNone`) and `Locker` mean what they mean above, and a lock not got in time is an error wrapping `auth.ErrLocked` with `fn` not run. Called with a context that carries a transaction, `LockedTx` joins it and takes the lock inside it on Postgres and SQLite (held until that transaction ends); MySQL's lock belongs to a connection, so there it is refused with `auth.ErrBadOperation`: call it outside the transaction. The settings are checked at each call: an empty `Name`, an unknown kind and `LockTimeoutSkip` are `auth.ErrBadOperation`. The seed of [`examples/core-options`](../../examples/core-options) uses it:

<!-- ds:block id=ensureaccount-9xt4bm2q -->
**app.ensureAccount** · [`examples/core-options/main.go:266-282`](../../examples/core-options/main.go#L266-L282)

```go
func (p *app) ensureAccount(ctx context.Context, addr, secret string) error {
	return p.auth.LockedTx(ctx, auth.LockConfig{Name: seedLock}, func(ctx context.Context, _ *sql.Tx) error {
		if _, err := p.auth.FindIdentity(ctx, email.KindEmail, addr, true); err == nil {
			return nil
		} else if !errors.Is(err, auth.ErrIdentityNotFound) {
			return err
		}
		u, err := p.auth.CreateUser(ctx, auth.NewUser{})
		if err != nil {
			return err
		}
		if _, err := p.auth.CreateIdentity(ctx, auth.NewIdentity{UserID: u.ID, Kind: email.KindEmail, Raw: addr, Verified: true, Primary: true}); err != nil {
			return err
		}
		return p.passwords.SetPassword(ctx, u.ID, password.Secret(secret))
	})
}
```
<!-- /ds:block hash=6737c3 -->

Check: `TestLockedTx_SerializesRuns` runs eight read-pause-write increments at once through four instances on each engine and finds all eight (without the lock: lost updates on Postgres and MySQL, `database is locked` on SQLite); `TestLockedTx_BehindATransactionPooler` does the same through PgBouncer in transaction mode and finds no advisory lock left; `TestLockedTx_Settings` pins the refusals, `LockNoWait` on a held lock, and the caller's transaction on each engine; `TestEnsureAccount_CopiesAtOnce` in the example seeds from four starts at once.

Check: `TestSweepIfDue` lets four callers look at once and finds exactly one run, then a look within the interval that does nothing and one an interval later that sweeps, on the three engines; `TestSweep_RunsOnceADay` in [examples/members-only](../../examples/members-only) is the same day in an app.

### Plugins' scheduled jobs: Maintain

Some plugins have work that is neither a request nor a cleanup: [`plugin/stale`](../plugins/stale.md) mails the owners of dormant accounts and, if asked, deletes the ones that never answer, and [`plugin/webhook`](../plugins/webhook.md) retries the webhook sends that failed. Such a plugin implements [`auth.Maintainer`](ds:block?id=core-maintainer-8rm3wk5q), and [`a.Maintain(ctx, o)`](ds:block?id=core-maintain-6wx9nq3v) runs every one of them in registration order:

<!-- ds:block id=core-maintainer-8rm3wk5q -->
**Maintainer** · [`maintain.go:32-34`](../../maintain.go#L32-L34)

```go
type Maintainer interface {
	Maintain(ctx context.Context, o MaintainOptions) (map[string]int64, error)
}
```
<!-- /ds:block hash=93413c -->

It is kept apart from `Sweep` on purpose. A sweep only deletes what already stopped mattering and is safe to run on a whim; a maintenance job can send mail and delete accounts, so it is asked for by name, and [`auth.MaintainOptions{DryRun: true}`](ds:block?id=core-maintainoptions-4qv7nx2k) reports what it would do, in the same counters, without sending, writing or deleting anything. The counters come back in the same shape as a sweep's, each prefixed with the plugin's name (`stale.warned`, `stale.deleted`). A failing plugin stops the run after recording what it had done, so a later plugin never works on an earlier one's half-finished state, and the error names the plugin. With no `Maintainer` registered the result is empty.

As with the sweep, nothing runs by itself: schedule `myapp auth maintain` (Step 5) daily, or call `a.Maintain` from a job of your own. A job must be idempotent, because a scheduler may run it twice, and a second run right after the first finds nothing left to do.

Check: `myapp auth maintain --dry-run` with `plugin/stale` registered prints `stale.warned 0` and the other counters on a fresh database.

## Step 9 — Upgrade the library

A new version of the library may declare more: a table, a column, an index, a data step. It raises the owner's generation with each such change, and `Migrate` makes what is new; the start-up log or `migrate status` shows it. Upgrading is `go get`, deploy, and the next start applies it. An older release started on the upgraded database changes nothing for that owner and starts while the newer changes only add, so a rollback works. Read the CHANGELOG entry for anything marked breaking before upgrading across a major version.

Check: `myapp auth migrate --dry-run` with the new binary lists the new changes and no `CHANGED` ones.

### v0.1.25: tables and indexes follow the naming convention

v0.1.25 names every table, index and unique constraint by the naming convention ([Databases, The naming convention](databases.md#the-naming-convention)): `auth_user` is `auth_users`, `auth_session_user_idx` is `authsession_user_id`, and so on for every plugin. The first start of v0.1.25 on a database an earlier release made, numbered or auto mode, renames each in place before anything else, with `ALTER TABLE ... RENAME`, `ALTER INDEX ... RENAME` and the like, so no table is dropped or copied and every row stays; on Postgres 18 the NOT NULL constraints named after the old table are renamed with it. The dry run before it lists each rename (`table "auth_users"`, `table "auth_sessions" index "authsession_user_id"`, …) and nothing else for a database the release before left.

- **The renames are breaking for older releases.** Each is recorded as breaking, so a release before v0.1.25 refuses to start on a renamed database: deploy v0.1.25 everywhere at once, not as a rolling deploy beside v0.1.24, and roll back by restoring the database, not by starting the older binary.
- **SQL you wrote by hand** against a table by its literal name (`SELECT ... FROM auth_user`) needs the new name, or better `a.TableName(auth.TableUser)`, which gives the real name whatever the configuration. The `Sweep` result's keys are `<owner>.<label>` and follow (`core.auth_sessions`).
- **To keep a table's old name,** `auth.RenameTable(auth.TableUser, "auth_user")` makes it the table's real name; nothing is renamed then but its indexes, which take the naming convention's names based on it.
- **A plugin of your own** keeps its table names and index names; `auth.TableSchema.Type` and `Was` move it to the naming convention the same way, in place ([Tables and migrations](../extending/05-tables-and-migrations.md)).

## Step 10 — Import users from another system

`a.ImportUsers(ctx, users)` moves accounts in through the same core API every sign-up uses, so the uniqueness rules, the plugins' data hooks and the column extensions all apply and no core table is written by hand. Each user is its own transaction: a row that fails (an id or address already taken, a malformed value, a hook's refusal) leaves nothing behind and is reported in its result while the rest land; the call returns `auth.ErrImportFailed` when any did. Ids and creation times can be kept (`ImportUser.ID`, `CreatedAt`), so the app's own rows keep their foreign keys; identities the other system had verified are imported verified, the rest as claims the user still proves here. No message goes out: the context is `auth.Quiet`, which makes `Deliver` drop everything, because a verify link sent during a migration of ten thousand accounts is ten thousand confused users. Passwords and other credentials follow through their plugin's own import, with the user ids the results carry.

<!-- ds:block id=core-importusers-9zk3wq6p -->
**Auth.ImportUsers** · [`import.go:72-103`](../../import.go#L72-L103)

```go
func (a *Auth) ImportUsers(ctx context.Context, users []ImportUser) ([]ImportResult, error) {
	if a.db == nil {
		return nil, ErrNoDatabase
	}
	ctx = Quiet(ctx)
	out := make([]ImportResult, 0, len(users))
	failed := 0
	for i, in := range users {
		res := ImportResult{Index: i}
		res.Err = a.Tx(ctx, func(ctx context.Context, _ sqlbTx) error {
			u, err := a.CreateUser(ctx, NewUser{ID: in.ID, Name: in.Name, Image: in.Image, CreatedAt: in.CreatedAt})
			if err != nil {
				return err
			}
			for _, idn := range in.Identities {
				if _, err := a.CreateIdentity(ctx, NewIdentity{UserID: u.ID, Kind: idn.Kind, Raw: idn.Value, Verified: idn.Verified, Primary: idn.Primary}); err != nil {
					return fmt.Errorf("identity %s %q: %w", idn.Kind, idn.Value, err)
				}
			}
			res.User = u
			return nil
		})
		if res.Err != nil {
			failed++
		}
		out = append(out, res)
	}
	if failed > 0 {
		return out, fmt.Errorf("%w: %d of %d", ErrImportFailed, failed, len(users))
	}
	return out, nil
}
```
<!-- /ds:block hash=4e557a -->

<!-- ds:block id=core-importuser-4hq7nx2m -->
**ImportUser** · [`import.go:32-42`](../../import.go#L32-L42)

```go
type ImportUser struct {
	// ID keeps the other system's id when it fits (opaque text, unique);
	// empty makes a new one. Keeping ids lets the app's own rows keep their
	// foreign keys.
	ID    string
	Name  string
	Image string
	// CreatedAt keeps the original sign-up time; zero means now.
	CreatedAt  time.Time
	Identities []ImportIdentity
}
```
<!-- /ds:block hash=870b06 -->

Check: after an import, `select count(*) from auth_identities where verified_at is not null` matches the verified addresses you passed, and the mailbox stayed empty.

## What can go wrong

- `auth: migrate: adopting auth_migrations: …: auth: a migration changed after it was applied: password/0001_password in auth_migrations` — a row of the old ledger does not match the migration as the release ran it for this configuration: the database was migrated with other column types (`WithSQLTypes`) or other table names (`WithTablePrefix`, `RenameTable`) than the app has now. Put the configuration back; nothing of that owner was adopted.
- `auth: migrate: migrate: the database has a migration this code does not know` (`migrate.ErrUnknownMigration`) — a newer release of a plugin still on `Migrator` ran a migration this one does not know. Run the newer release, or remove the plugin's row by hand if it was undone.
- `auth: migrate: migrate: the database is newer than this release` (`migrate.ErrNewerDatabase`) — the database holds a breaking change of a newer generation; this release would fail on it. Run the newer release.
- `migrate.ErrNotInPhase1` on MySQL — a declaration adds a `UNIQUE` constraint inside `CREATE TABLE` to a table that exists; declare it as a unique index. No auth release declares one.
- an error wrapping `auth.ErrLocked` from `Migrate` — another instance is migrating and the wait ran out; wait and retry. MySQL waits a minute, SQLite until the context ends or the lock row is fifteen minutes old.
- `auth migrations are pending; run "auth migrate" first` — the example's strict start; run the migrate step.
- `auth: no database configured; pass auth.WithDB` — `Migrate` or `Sweep` without `WithDB`.
- `auth: schema is behind the code: 1 pending migration(s): ubgo/auth/table "auth_users" column "sessions_valid_after"; 1 missing column(s): auth_users.sessions_valid_after` — `RequireSchema` or `migrate check` found the database lacks something the code writes: a hand-edited schema, or a database created by another tool from an older script. `Migrate` makes it.
- `auth: engine not supported: "…"` — the dialect is not Postgres, MySQL or SQLite.
- A table that `orphans` reports although its plugin is registered — the plugin owns the table but does not list it in `Tables()`; that is the plugin's bug.

## Next

- [Databases](databases.md): what the tables hold and how to read them.
- [Tables and migrations](../extending/05-tables-and-migrations.md): how a plugin declares its tables.
