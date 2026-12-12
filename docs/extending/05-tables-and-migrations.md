# Tables and migrations

You will have a plugin that owns a table of its own: declared to the core once, in portable column types, created and kept current by `sqlb/contrib/migrate`'s auto mode on every engine, read and written through typed columns, and recorded in the same ledger as the core's tables.

## Before you start

- [Plugin anatomy](01-plugin-anatomy.md) and [Operations](02-operations.md): the table is read and written from operations.
- The example is [`examples/plugin-tables/devices`](../../examples/plugin-tables/devices/devices.go): each user names the devices they trust. `go test ./plugin-tables/...` in `examples/` runs it on SQLite; the library's own tables are tested on Postgres and MySQL too, and a plugin table should be.
- A column a plugin adds to `auth_users` is a different thing, and simpler: see [Hooks](03-hooks.md). Reach for a table when the data is many rows per user, or larger than a flag, a timestamp or a short string.

## Step 1 — Name the table and its columns, typed

Give the table the library's `auth_` prefix, so `auth migrate orphans` knows it is the library's once the plugin is gone, and a short alias no other plugin uses. Then declare every column with the Go type it holds: `sqlb.Col[time.Time]` cannot be compared with a string, so a wrong comparison is a compile error instead of a query that matches nothing.

The constant is the table's *label*, not necessarily its name in the database: an app may rename every table with `auth.WithTablePrefix` or yours alone with `auth.RenameTable(devices.TableDevice, "trusted_devices")`, and your plugin must keep working. The rule that makes that true is simple: **always build SQL through the Auth; never concatenate a table constant into SQL.** A statement built with `sqlb` and run through `a.Exec`, `a.One` or `a.Each` renders the real name by itself; DDL, which you write as text, names the table with `a.TableName(TableDevice)`. The library's own test suite enforces the rule on its plugins' source (`TestGuard_TableNamesNeverConcatenated`), and a second run of its integration suite with every table prefixed proves it on a database.

<!-- ds:block id=devices-columns-484sberx -->
**TableDevice** · [`examples/plugin-tables/devices/devices.go:80`](../../examples/plugin-tables/devices/devices.go#L80-L80)

```go
	TableDevice = sqlb.Table{Name: TableNameDevice, Alias: TableAliasDevice}
```
<!-- /ds:block hash=79e633 -->

The row type a query fills, with a `Bindings` function that pairs each column with its field:

<!-- ds:block id=devices-bindings-vwbmdb3p -->
**Bindings** · [`examples/plugin-tables/devices/devices.go:97-99`](../../examples/plugin-tables/devices/devices.go#L97-L99)

```go
func Bindings(d *Device) []sqlb.Binding {
	return []sqlb.Binding{sqlb.Bind(ID, &d.ID), sqlb.Bind(Name, &d.Name), sqlb.Bind(CreatedAt, &d.CreatedAt)}
}
```
<!-- /ds:block hash=30a53e -->

Check: the alias is not one of `auth.ReservedAliases` (`u`, `i`, `s`, `v`, `oc`) and not another plugin's. `auth.New` refuses a collision by name.

## Step 2 — Declare the table with TableOwner

`Tables` tells the core which tables and aliases the plugin brings into statements. The core refuses two plugins that claim one alias at `auth.New`, naming both, instead of the ambiguous-column error that would otherwise appear inside an unrelated query.

<!-- ds:block id=core-tableowner-pwddjxec -->
**TableOwner** · [`plugin.go:50-52`](../../plugin.go#L50-L52)

```go
type TableOwner interface {
	Tables() []sqlb.Table
}
```
<!-- /ds:block hash=753ff0 -->

<!-- ds:block id=devices-tables-abyjw3he -->
**Plugin.Tables** · [`examples/plugin-tables/devices/devices.go:192`](../../examples/plugin-tables/devices/devices.go#L192-L192)

```go
func (p *Plugin) Tables() []sqlb.Table { return []sqlb.Table{TableDevice} }
```
<!-- /ds:block hash=f52537 -->

Check: `auth migrate orphans` on a database that has your table, with the plugin registered, lists nothing. Remove the plugin from the list and it prints a `table` line for `auth_device`.

## Step 3 — Describe the table with SchemaDeclarer

The plugin describes its table and the core does the rest: [`auth.SchemaDeclarer`](ds:block?id=core-schemadeclarer-q7m2kd5w)'s `Schema(engine, t)` returns a [`PluginSchema`](ds:block?id=core-pluginschema-w4n8kp2d), and the core renders each [`auth.TableSchema`](ds:block?id=core-tableschema-8nq2wk6x) in it into the engine's `CREATE TABLE` under the table's real name (the app's `auth.WithTablePrefix` or `auth.RenameTable` applies), in the app's column types ([`auth.WithSQLTypes`](ds:block?id=opt-withsqltypes-8pz4qm2k) applies), and hands it to auto mode as the plugin's own owner, `ubgo/auth/plugin/<name>`. The plugin writes no SQL.

<!-- ds:block id=core-schemadeclarer-q7m2kd5w -->
**SchemaDeclarer** · [`contribute.go:71-73`](../../contribute.go#L71-L73)

```go
type SchemaDeclarer interface {
	Schema(engine string, t SQLTypes) (PluginSchema, error)
}
```
<!-- /ds:block hash=b65cb5 -->

<!-- ds:block id=core-pluginschema-w4n8kp2d -->
**PluginSchema** · [`contribute.go:78-96`](../../contribute.go#L78-L96)

```go
type PluginSchema struct {
	// Generation numbers the plugin's definitions, 1 or more, raised with
	// every change to its tables, statements or column extensions; a release
	// below the database's changes nothing for the plugin (contrib/migrate's
	// Contribution.Generation). Zero is PluginBaseGeneration.
	Generation int
	// Tables are the plugin's own tables.
	Tables []TableSchema
	// Statements are the plugin's data steps (migrate.Once, OnChange, Step),
	// run after its tables, each recorded once.
	Statements []migrate.Statement
	// History is every numbered migration the plugin shipped before it
	// declared its tables, with its statements exactly as the release ran
	// them, for this engine, these types and the app's table names: kept
	// frozen, never rebuilt. A database those releases migrated is adopted
	// from it (each row's checksum checked once), and a row it does not list
	// is reported as one a newer release wrote.
	History []Migration
}
```
<!-- /ds:block hash=eccd69 -->

A `TableSchema` has a primary key (`ID`, one generated id, or `PrimaryKey` for any other key), [`SchemaColumn`](ds:block?id=core-schemacolumn-5kq8wn2x)s with a portable `ColumnType`, `Nullable`, `Default` and `Unique`, and [`SchemaIndex`](ds:block?id=core-schemaindex-3wn7kq4d)es, each created as `<real table name>_<index>` so two prefixed instances in one Postgres schema never collide. Setting `Type` to the table's type name (`AcmeDevice` for `acme_devices`) names the indexes and unique constraints by the naming convention instead, as the built-in plugins do ([The naming convention](../concepts/databases.md#the-naming-convention)); `Was`, the label the table had before, renames the table and every index and constraint named the old way in place on the next start, and a plugin's frozen history writes the old names through [`a.TableNameAs`](ds:block?id=core-tablenameas-7wq3nk5d). Type a column that holds a generated id or refers to one (your primary key from `a.NewID`, `user_id`) `ColumnID`, and other short indexed text (a status, a kind) `ColumnKey`: an app that passes `SQLTypes{ID: "UUID"}` gets UUID ids, and a `Key` column must still hold `"active"`. A column that stores `""` for "none" stays `ColumnKey`, because a UUID column cannot hold `""`. There is no foreign key and no `ON DELETE CASCADE`: the library creates none anywhere (ADR-0002), tables are plain storage, and a user's rows are removed in Go by the declaration in step 4 below.

<!-- ds:block id=devices-migrations-kn89f6ym -->
**Plugin.Schema** · [`examples/plugin-tables/devices/devices.go:225-244`](../../examples/plugin-tables/devices/devices.go#L225-L244)

```go
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table: TableDevice,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColName, Type: auth.ColumnShortText},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColUserID, ColName}}},
		}},
		History: history,
	}, nil
}
```
<!-- /ds:block hash=699f54 -->

A plugin with several tables keeps the list in `Schema` short and gives each table its own function in its own file, as the built-in plugins do (`plugin/twofactor/table_device.go`): a comment saying what one row is, one column per line, and a comment on each unique constraint and index naming the query it serves.

`Generation` numbers the plugin's declarations: raise it with every change to `Schema` (a column, an index, a data step). Auto mode keeps an older release from undoing a newer one's change by comparing generations, so a change shipped under the old number is a bug; `migratetest.Generations` from `sqlb/contrib/migrate` makes it a test failure, as the integration suite here does for every built-in owner (`TestDDL_GenerationsAreRaisedWithEveryChange`, which records each owner's generation and state per engine in `testdata/generations.txt`). `Statements` are data steps, such as `migrate.Once("fill_x", migrate.Write(q))`, run once after the plugin's tables. A change to a table that shipped is a change to the declaration and a raised generation, never a new migration.

`History` is only for a plugin that shipped numbered migrations before it declared its table: every one of them, frozen exactly as the release ran it, so a database that release migrated is adopted without anything running again (see [Migrations and maintenance](../concepts/migrations-and-maintenance.md)). A new plugin leaves it empty. A data step that lived inside such a migration is `migrate.Once(...).IsMigration("0002_name")`: a database that ran the migration records the step, others run it.

The older interfaces still work for a plugin that writes its own DDL: [`auth.TypedMigrator`](ds:block?id=core-typedmigrator-5rk8wd3n), whose `TypedMigrations(engine, t)` is handed the same types, and [`auth.Migrator`](ds:block?id=core-migrator-2zu9w44h). Their [`Migration`](ds:block?id=core-migration-jfbu8by8)s run in auto mode as the plugin owner's hand-written migrations, each recorded once, and [`a.SchemaMigration`](ds:block?id=core-schemamigration-6wq3nk8x) renders a `TableSchema` as one. `auth.New` refuses `WithSQLTypes` for the app's engine while a plugin implements only `Migrator`, because its tables would keep the built-in types beside core tables that changed.

<!-- ds:block id=core-sqltypes-m9pb5g5x -->
**SQLTypes** · [`migrate.go:275-309`](../../migrate.go#L275-L309)

```go
type SQLTypes struct {
	// ID is a column that holds a generated row id (Auth.NewID, or the
	// app's WithIDs generator) or refers to one: every primary key the
	// library generates, user_id, session_id, an organization's or a team's
	// id. Override it to give ids a native type (UUID on Postgres). A column
	// that may hold "" or a value the library did not generate (a provider's
	// client id, a JWT id, a connection name) is a Key instead, because a
	// native id type refuses those.
	ID string
	// Key is a short indexed text that is not a generated id: a kind, a
	// purpose, a status, an operation id, a slug, a provider's subject.
	Key string
	// Text is a short display string.
	Text string
	// Value is an identifier value or an address.
	Value string
	// Long is a URL, a user agent or free text up to a few kilobytes.
	Long string
	// Timestamp holds a UTC instant with at least microsecond precision.
	Timestamp string
	// Bool is a flag; MySQL spells it BOOLEAN, which is TINYINT(1).
	Bool string
	// Hash is a 32-byte digest.
	Hash string
	// Bytes is a short binary value such as a WebAuthn credential id, at most
	// 1024 bytes, and indexable on every engine.
	Bytes string
	// Doc is a large text value such as a JSON document, unindexed.
	Doc string
	// Int is a 64-bit integer: a counter or a numeric setting.
	Int string
	// TableSuffix ends every CREATE TABLE. On MySQL it sets the byte-exact
	// collation.
	TableSuffix string
}
```
<!-- /ds:block hash=609c09 -->

Check: `go run ./plugin-tables auth migrate sql` prints `CREATE TABLE "auth_device"` with its key and unique constraint. Run the plugin's tests against each engine you support, because the engine is what finds a type it refuses; the integration suite in this repository is the model.

## Step 4 — Declare which rows belong to a user

There is no foreign key, so the core must be told which column of your table holds the user id. `UserTableOwner` is that declaration: `a.DeleteUser` deletes the rows whose column equals the user's id, in plugin order, before the identities, the tokens, the sessions and the user row, all in the one deleting transaction. A table with a user column that is not listed keeps its rows after the user is gone; the library's integration suite refuses such a table among its own plugins (`TestGuard_UserTablesAreDeleted` reads every table a migration creates and every registered user table), and a plugin in your own repository should carry the same check.

<!-- ds:block id=core-usertable-8kq2mw4n -->
**UserTable** · [`usertables.go:25-32`](../../usertables.go#L25-L32)

```go
type UserTable struct {
	// Table is one the plugin declares through TableOwner; New refuses one
	// it does not, because the registry would then name a table nobody
	// creates.
	Table sqlb.Table
	// Column holds the user id, as "user_id".
	Column string
}
```
<!-- /ds:block hash=6ac7fa -->

<!-- ds:block id=core-usertableowner-3nv9qx7m -->
**UserTableOwner** · [`usertables.go:42-44`](../../usertables.go#L42-L44)

```go
type UserTableOwner interface {
	UserTables() []UserTable
}
```
<!-- /ds:block hash=41dd5f -->

<!-- ds:block id=devices-usertables-2hq7kx9m -->
**Plugin.UserTables** · [`examples/plugin-tables/devices/devices.go:200-202`](../../examples/plugin-tables/devices/devices.go#L200-L202)

```go
func (p *Plugin) UserTables() []auth.UserTable {
	return []auth.UserTable{{Table: TableDevice, Column: ColUserID}}
}
```
<!-- /ds:block hash=594fa6 -->

`auth.New` refuses a `UserTable` naming a table the plugin does not return from `Tables`, a column that is not an identifier, or a pair listed twice (`auth.ErrBadUserTable`). A plugin with parent-child rows of its own (an organization and its members, say) deletes the children in Go too, in the operation that deletes the parent; nothing in the database does it.

Check: `a.UserTables()` lists `auth_device.user_id`, and the test that deletes a user finds no devices left.

## Step 5 — Apply it: one ledger

`Auth.Migrate` hands the core's declarations and every plugin's to auto mode in one call: it creates what is missing, records each change in the ledger (`sqlb_migrations`) under its owner, and a second run finds nothing. A lock serializes two instances starting at once. An application that migrates its own modules with auto mode includes the plugin's owner through `a.Contributions()`, with no change to the plugin ([one ledger for the whole application](../concepts/migrations-and-maintenance.md#step-2--one-ledger-for-the-whole-application)).

The app decides when to migrate. The example migrates at start-up; a deployment that wants control hands the arguments to `authcli`, whose `migrate` command knows the app's plugin list:

```sh
myapp auth migrate --dry-run   # list what would be made, change nothing
myapp auth migrate             # make it, and print each change
myapp auth migrate sql         # the script that creates every table, for review or another tool
myapp auth migrate status      # the pending changes and any changed migration
myapp auth migrate orphans     # tables, columns and owners no registered plugin claims
```

```text
applied ubgo/auth: table "auth_users"
applied ubgo/auth/plugin/email: table "auth_users" column "primary_email"
applied ubgo/auth/plugin/password: table "auth_passwords"
applied ubgo/auth/plugin/devices: table "auth_device"
```

Check: a second `auth migrate` prints `nothing to apply`. Add a column to `Schema` without raising `Generation` and `migratetest.Generations` fails; raise it and `auth migrate --dry-run` lists the column.

## Step 6 — Write rows with Exec, read them with One and Each

Every statement a plugin runs goes through the core handle: `Exec` for writes, `One` for a read that expects one row, `Each` for a read over every row. All three take a sqlb builder, render it, and run it on the connection for `ctx` — the open transaction when there is one, so a write inside a mutation joins the mutation's transaction and a failure rolls everything back together.

<!-- ds:block id=core-statement-bkwcgy25 -->
**Statement** · [`tx.go:172-174`](../../tx.go#L172-L174)

```go
type Statement interface {
	Build() (sqlb.Query, error)
}
```
<!-- /ds:block hash=9108ec -->

<!-- ds:block id=core-exec-yaek8r9j -->
**Auth.Exec** · [`tx.go:199-213`](../../tx.go#L199-L213)

```go
func (a *Auth) Exec(ctx context.Context, s Statement) (int64, error) {
	c, q, err := a.prepare(ctx, s)
	if err != nil {
		return 0, err
	}
	ctx, end := a.dbSpan(ctx, q.SQL)
	res, err := c.ExecContext(ctx, q.SQL, q.Args...)
	if err != nil {
		end(err)
		return 0, err
	}
	n, err := res.RowsAffected()
	end(err)
	return n, err
}
```
<!-- /ds:block hash=737168 -->

<!-- ds:block id=core-one-gc295a2p -->
**Auth.One** · [`tx.go:220-230`](../../tx.go#L220-L230)

```go
func (a *Auth) One(ctx context.Context, s Statement) error {
	c, q, err := a.prepare(ctx, s)
	if err != nil {
		return err
	}
	ctx, end := a.dbSpan(ctx, q.SQL)
	err = sqlb.One(ctx, c, q)
	// No row is an answer, not a failed statement.
	end(ignoreNoRows(err))
	return err
}
```
<!-- /ds:block hash=c426a7 -->

<!-- ds:block id=core-each-h7cmxjbg -->
**Auth.Each** · [`tx.go:245-254`](../../tx.go#L245-L254)

```go
func (a *Auth) Each(ctx context.Context, s Statement, fn func() error) error {
	c, q, err := a.prepare(ctx, s)
	if err != nil {
		return err
	}
	ctx, end := a.dbSpan(ctx, q.SQL)
	err = sqlb.Each(ctx, c, q, fn)
	end(err)
	return err
}
```
<!-- /ds:block hash=72b98b -->

An app that writes rows of its own in the same transaction as a sign-up wraps the call in `Auth.Tx`; every library call made with the `ctx` it hands out joins that transaction, and effects and messages wait for its commit:

<!-- ds:block id=core-tx-7y49gnwg -->
**Auth.Tx** · [`tx.go:41-55`](../../tx.go#L41-L55)

```go
func (a *Auth) Tx(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if st := txFrom(ctx); st != nil {
		return fn(ctx, st.tx)
	}
	if a.db == nil {
		return ErrNoDatabase
	}
	return a.runTx(ctx, func(txCtx context.Context) (*sql.Tx, error) {
		tx, err := a.db.BeginTx(txCtx, nil)
		if err != nil {
			return nil, fmt.Errorf("auth: begin transaction: %w", err)
		}
		return tx, nil
	}, fn)
}
```
<!-- /ds:block hash=6d0a32 -->

The add operation counts, inserts, and maps the unique constraint's refusal to its own error with `auth.IsUniqueViolation`, which knows each engine's duplicate-key error:

<!-- ds:block id=devices-doadd-9uz3f877 -->
**Plugin.doAdd** · [`examples/plugin-tables/devices/devices.go:298-324`](../../examples/plugin-tables/devices/devices.go#L298-L324)

```go
func (p *Plugin) doAdd(ctx context.Context, c *auth.Call, in AddRequest) (auth.Done, error) {
	n := utf8.RuneCountInString(in.Name)
	if n == 0 || n > MaxNameLength {
		return auth.Done{}, ErrNameInvalid
	}
	var have int64
	if err := p.a.One(ctx, p.a.Select().Columns(sqlb.Bind(sqlb.Count(), &have)).From(TableDevice).Where(sqlb.Eq(UserID, c.User.ID))); err != nil {
		return auth.Done{}, err
	}
	if have >= int64(p.max) {
		return auth.Done{}, ErrTooMany
	}
	id, err := p.a.NewID(IDPrefix)
	if err != nil {
		return auth.Done{}, err
	}
	_, err = p.a.Exec(ctx, sqlb.NewInsert(p.a.Dialect()).Into(TableDevice).Row(
		sqlb.Set(ID, id), sqlb.Set(UserID, c.User.ID), sqlb.Set(Name, in.Name), sqlb.Set(CreatedAt, p.a.Now()),
	))
	if auth.IsUniqueViolation(err) {
		return auth.Done{}, ErrNameTaken
	}
	if err != nil {
		return auth.Done{}, err
	}
	return auth.Done{OK: true}, nil
}
```
<!-- /ds:block hash=d380a8 -->

The list reads rows in a fixed order. Order by a timestamp alone is not fixed: rows created in one clock tick come back in a different order on MySQL than on SQLite, so a second column breaks the tie:

<!-- ds:block id=devices-dolist-z8ny3ckw -->
**Plugin.doList** · [`examples/plugin-tables/devices/devices.go:330-338`](../../examples/plugin-tables/devices/devices.go#L330-L338)

```go
func (p *Plugin) doList(ctx context.Context, c *auth.Call, _ struct{}) (ListResult, error) {
	var row Device
	out := ListResult{Devices: []Device{}}
	q := p.a.Select().Columns(Bindings(&row)...).From(TableDevice).
		Where(sqlb.Eq(UserID, c.User.ID)).
		Order(sqlb.OrderBy(CreatedAt, sqlb.SortAsc), sqlb.OrderBy(ID, sqlb.SortAsc))
	err := p.a.Each(ctx, q, func() error { out.Devices = append(out.Devices, row); return nil })
	return out, err
}
```
<!-- /ds:block hash=1a0959 -->

The remove operation puts the user id in the `WHERE`, which is what keeps deleting by id safe; `Exec` returns how many rows matched, so another user's id is a clean "not found":

<!-- ds:block id=devices-doremove-625naawv -->
**Plugin.doRemove** · [`examples/plugin-tables/devices/devices.go:344-353`](../../examples/plugin-tables/devices/devices.go#L344-L353)

```go
func (p *Plugin) doRemove(ctx context.Context, c *auth.Call, in RemoveRequest) (auth.Done, error) {
	n, err := p.a.Exec(ctx, sqlb.NewDelete(p.a.Dialect()).From(TableDevice).Where(sqlb.Eq(ID, in.ID), sqlb.Eq(UserID, c.User.ID)))
	if err != nil {
		return auth.Done{}, err
	}
	if n == 0 {
		return auth.Done{}, ErrNotFound
	}
	return auth.Done{OK: true}, nil
}
```
<!-- /ds:block hash=1df232 -->

`One` returns `sqlb.ErrNoRows` when there is no row; map it to your own not-found error at the call site. Core tables stay closed: a plugin changes a core row only through the core API (`CreateIdentity`, `SetUserColumn`, …), whatever runs the statement, and the library's own tests enforce that on its plugins' source.

Check: `go test ./plugin-tables/...` passes, and the test that deletes a user finds no devices left, through the `UserTables` declaration of step 4.

## Step 7 — Clean up with Sweeper

Rows that stop mattering — expired codes, finished invitations — are deleted by `Auth.Sweep`, which an app runs from a scheduled job or with `myapp auth sweep`. A plugin with such rows implements `Sweeper`; the core calls it with the cutoff and reports the count under the plugin's name next to its own tables.

<!-- ds:block id=core-sweeper-53n87sy4 -->
**Sweeper** · [`sweep.go:23-25`](../../sweep.go#L23-L25)

```go
type Sweeper interface {
	Sweep(ctx context.Context, cutoff time.Time) (int64, error)
}
```
<!-- /ds:block hash=90499e -->

The devices table has nothing that expires. The tickets plugin in [`examples/plugin-sweeper`](../../examples/plugin-sweeper/README.md) does: each row is a link that opens for [five minutes](ds:block?id=tickets-defaultttl-7kq2wm4n), and its `Sweep` is one `DELETE` on an indexed column, safe to run from several instances at once.

<!-- ds:block id=tickets-sweep-9mw4xq2k -->
**Plugin.Sweep** · [`examples/plugin-sweeper/tickets/tickets.go:250-252`](../../examples/plugin-sweeper/tickets/tickets.go#L250-L252)

```go
func (p *Plugin) Sweep(ctx context.Context, cutoff time.Time) (int64, error) {
	return p.a.Exec(ctx, sqlb.NewDelete(p.a.Dialect()).From(TableTicket).Where(sqlb.Less(ExpiresAt, cutoff)))
}
```
<!-- /ds:block hash=79d9f2 -->

`Auth.Sweep(ctx, retention)` passes now minus the retention ([a week](ds:block?id=defaultsweepretention-shqfpbr3) from `auth sweep`, which `--retention` changes), so a row stays a while after it stopped working, which helps support, and then goes. Sweeping is storage hygiene, never a security boundary: the plugin's own read must refuse an expired row whether or not a sweep has run, as the tickets plugin's redeem does. Index the column you sweep by. The sweep is otherwise a full table scan, from a job that runs every few minutes.

Try it:

```sh
go run ./plugin-sweeper auth sweep
```

```text
core.auth_codes	0
core.auth_sessions	0
core.auth_verifications	0
tickets	0
```

Check: `myapp auth sweep` prints one line per table it touched, the core's first, then each plugin's name, with the count deleted. `TestTickets_ExpireThenSweep` expires a ticket with a test clock, finds it refused before any sweep, swept once under `tickets`, and a second sweep finding nothing; `TestTickets_RetentionKeepsRecentlyExpired` checks the retention.

## What can go wrong

- `auth: engine not supported: "oracle"` — the dialect given to `auth.WithDB` is one the core has no DDL for. `auth.CheckEngine` returns the same error from your `Schema`.
- `auth: plugin "devices": auth: table schema is not valid: …` — the `TableSchema` names a column twice, an index over a column it does not have, a type that is not a `ColumnType`, or no primary key.
- `ubgo/auth/plugin/devices: its state on postgres changed under generation 1; raise its Generation` — `migratetest.Generations` found a changed declaration under an old generation. Raise `Generation`, then rewrite the record with `SQLB_UPDATE_GENERATIONS=1`.
- `auth: table alias conflicts with a registered alias: alias "dv" claimed by plugin "x" and by plugin "devices" (table auth_device)` — two plugins chose one alias; rename yours.
- `auth: … a migration changed after it was applied: devices/0001_devices in auth_migrations` — `History` is not the migration exactly as the release ran it; restore it byte for byte. Never edit `History`; change `Schema` and raise `Generation`.
- `migrate.ErrNotInPhase1` on MySQL — the change to `Schema` adds an entry to `Uniques` (a `UNIQUE` constraint inside `CREATE TABLE`) of a table that exists. Use `SchemaColumn.Unique` or a unique `SchemaIndex`, which is an index added on every engine; `Uniques` is only for tables as earlier releases created them.
- `auth: plugin writes a column it does not own: "devices" writes "name"` — `auth.SetUserColumn` is for a plugin's own column on `auth_users`; a plugin table is written with `Exec`.
- `no such table: auth_device` under `auth.WithTablePrefix` or `auth.RenameTable` — a statement named the table by its constant instead of through the Auth. Build it with `sqlb` against `TableDevice`, or name it with `a.TableName(TableDevice)`.
- `auth: RenameTable names a table that no registered plugin or the core declares: "auth_device"` — the app renamed your table but did not list your plugin, or your plugin does not return the table from `Tables`.
- `auth: user table is not valid: plugin "devices" lists "auth_devices", which it does not declare in Tables` — `UserTables` names a table `Tables` does not return; use the same table value in both.
- Rows of a deleted user are still in your table — the table is not in `UserTables`. Add it; there is no foreign key to fall back on.
- `sqlb: update or delete has no WHERE; call All() to affect every row` — a delete or update without a condition is refused at render time, before it reaches the database.

## Next

- [Session rules](07-session-rules.md): conditions on every session, and a second factor.
- [Extend sessions](08-extend-sessions.md): where sessions live, a cache in front of them, and lifetimes per client.
