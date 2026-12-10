# One ledger for the whole application

An application whose own modules already migrate with `sqlb/contrib/migrate`'s auto mode takes auth onto the same ledger: one `migrate.Auto` call creates the shop's own table (`shop_order`, owner `acme/shop`) and every table auth and its plugins declare, under the application's lock, recorded in the application's ledger (`shop_schema`). Auth is pointed at that ledger with `auth.WithMigrationLedger`, so its `RequireSchema`, `MigrationStatus`, `UnknownMigrations` and `Orphans` read what the one call wrote. The guide is [Migrations and maintenance › One ledger for the whole application](../../docs/concepts/migrations-and-maintenance.md#step-2--one-ledger-for-the-whole-application).

## Run it

```sh
cd examples
go run ./one-ledger
```

It is a release job: it creates `one-ledger.db` (SQLite), migrates everything, checks auth's schema and exits. Run it again and it changes nothing. Run the test with `go test ./one-ledger/`.

```text
2026/12/06 08:33:34 migrated acme/shop: table "shop_order"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_codes"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_delivery_outboxes"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_identities"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_rate_limits"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_sessions"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_sweep_runs"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_users"
2026/12/06 08:33:34 migrated ubgo/auth: table "auth_verifications"
2026/12/06 08:33:34 migrated ubgo/auth/plugin/email: table "auth_users" column "primary_email"
2026/12/06 08:33:34 migrated ubgo/auth/plugin/email: table "auth_users" column "email_verified_at"
2026/12/06 08:33:34 migrated ubgo/auth/plugin/password: table "auth_passwords"
2026/12/06 08:33:34 schema ok
```

## The code

`migrateAll` is the whole integration: auth's owners from `a.Contributions()` beside the application's own, and auth's old ledger from `a.MigrateConfig().Legacy`, so a database the numbered releases of auth (up to v0.1.15) migrated switches at its first run with nothing run again. The application keeps its own ledger table and lock; `auth.WithMigrationLock` is for `a.Migrate` only.

## What the test pins

`TestOneLedger_EverythingOnTheApplicationsLedger`: two runs on an empty database, the second changing nothing; auth's `RequireSchema` and `MigrationStatus` pass on the shared ledger; the shop's and auth's owners are on it; and no second ledger (`sqlb_migrations`) was created beside it. On Postgres and MySQL, and on a database the last numbered release migrated, the same call is run by `TestSwitch_OneAutoForTheWholeApplication` in the integration suite.
