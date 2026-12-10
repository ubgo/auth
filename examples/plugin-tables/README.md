# Write a plugin: a table of its own

A signed-in user names the devices they trust, lists them and removes them. The rows live in a table the plugin owns, `auth_device`, which the plugin declares once in portable column types (`Schema`); the core writes each engine's DDL from it. The plugin lives in [`devices/`](devices/devices.go) and uses only exported API, so a plugin in your own repository can do everything it does. The guide [Tables and migrations](../../docs/extending/05-tables-and-migrations.md) walks through it step by step.

## Run it

```sh
cd examples
go run ./plugin-tables
```

It creates `plugin-tables.db` (SQLite), migrates it, and listens on `http://localhost:8081`. `go run ./plugin-tables auth migrate sql` prints the schema and `go run ./plugin-tables auth migrate status` what is still to do, through `authcli`. Run the tests with `go test ./plugin-tables/...`.

## Walkthrough

At start-up the core creates the plugin's table with its own and the other plugins' (contrib/migrate's auto mode):

```text
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_codes"
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_delivery_outboxes"
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_identities"
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_rate_limits"
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_sessions"
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_sweep_runs"
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_users"
2026/12/06 07:27:11 migrated ubgo/auth: table "auth_verifications"
2026/12/06 07:27:11 migrated ubgo/auth/plugin/devices: table "auth_device"
2026/12/06 07:27:11 migrated ubgo/auth/plugin/email: table "auth_users" column "primary_email"
2026/12/06 07:27:11 migrated ubgo/auth/plugin/email: table "auth_users" column "email_verified_at"
2026/12/06 07:27:11 migrated ubgo/auth/plugin/password: table "auth_passwords"
2026/12/06 07:27:11 listening on http://localhost:8081
```

Every route needs a session, and the pipeline enforces that before the plugin's code runs:

```sh
curl -s localhost:8081/auth/devices/list
```

```json
{"error":{"code":"auth.signed_out","message":"Sign in to continue."}}
```

Sign up, then add two devices. A second device with the same name is refused with the plugin's own error code, which the database's unique constraint enforces:

```sh
curl -s -c cookies.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery staple"}'
curl -s -b cookies.txt -X POST localhost:8081/auth/devices/add -H 'Origin: http://localhost:8081' -d '{"name":"Laptop"}'
curl -s -b cookies.txt -X POST localhost:8081/auth/devices/add -H 'Origin: http://localhost:8081' -d '{"name":"Laptop"}'
curl -s -b cookies.txt -X POST localhost:8081/auth/devices/add -H 'Origin: http://localhost:8081' -d '{"name":"Phone"}'
```

```json
{"user":{"id":"usr_3w6ebxtc2sy7gnztkbp3t3xf","name":"","image":""},"verificationRequired":false,"secondFactorRequired":false}
{"ok":true}
{"error":{"code":"devices.name_taken","message":"You already have a device with that name."}}
{"ok":true}
```

List them, remove one (removing needs a recent sign-in; this one is seconds old), and list again:

```sh
curl -s -b cookies.txt localhost:8081/auth/devices/list
curl -s -b cookies.txt -X POST localhost:8081/auth/devices/remove -H 'Origin: http://localhost:8081' -d '{"id":"dev_d2p6hs5gn3nh2oqz7l4qgc4q"}'
curl -s -b cookies.txt localhost:8081/auth/devices/list
```

```json
{"devices":[{"id":"dev_d2p6hs5gn3nh2oqz7l4qgc4q","name":"Laptop","createdAt":"2026-10-01T04:18:00.790868Z"},{"id":"dev_iwdi54q5vz7y67h5eepgvege","name":"Phone","createdAt":"2026-10-01T04:18:00.813012Z"}]}
{"ok":true}
{"devices":[{"id":"dev_iwdi54q5vz7y67h5eepgvege","name":"Phone","createdAt":"2026-10-01T04:18:00.813012Z"}]}
```

The schema command prints the plugin's table next to the core's, rendered from its declaration in the engine's own spellings, and after start-up nothing is pending:

```sh
go run ./plugin-tables auth migrate sql | grep auth_device
go run ./plugin-tables auth migrate status
```

```text
CREATE TABLE "auth_device" ("id" TEXT NOT NULL, "user_id" TEXT NOT NULL, "name" TEXT NOT NULL, "created_at" TIMESTAMP NOT NULL, PRIMARY KEY ("id"));
CREATE UNIQUE INDEX "auth_device_user_id_name_key" ON "auth_device" ("user_id", "name");
0 pending, 0 changed, 0 total
```

The plugin shipped a numbered migration, `0001_devices`, before it declared its table; `Schema` hands it back as `History`, frozen, so a database that ran it is adopted unchanged. A new plugin leaves `History` empty.

## What the tests pin

- The three operations over HTTP, with each refusal's code (`devices.name_invalid`, `devices.name_taken`, `devices.too_many`, `devices.not_found`), and that another user's device id matches nothing.
- The Go API (`Plugin.Add`) runs the same pipeline: a call with no session is `auth.ErrSignedOut`.
- `auth migrate sql` includes the table; `auth migrate status` lists nothing pending after `Migrate`.
- A device limit of zero is refused by `auth.New`, naming the plugin.
- Deleting a user deletes their devices: the plugin lists `auth_device.user_id` in `UserTables`, and `a.DeleteUser` removes the rows in Go; there is no foreign key.
- The plugin names its table through the core (`a.TableName(TableDevice)`), never by concatenating `TableNameDevice`, so an app that renames the tables with `auth.WithTablePrefix` or `auth.RenameTable(devices.TableDevice, …)` keeps working.
