package auth

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate"
	"github.com/ubgo/sqlb/ddl"
)

// Auth's tables in contrib/migrate's auto mode. The core and every plugin
// hand their tables to migrate.Auto as contributions, one owner each, and an
// application that migrates its own modules the same way passes them in its
// one Auto call (Contributions), so the whole database is on one ledger.
// Migrate is that call for an application that uses auth alone.

// Owner names in the ledger. A plugin's owner is PluginOwnerPrefix and its
// Name. Under WithTablePrefix both end in "@<prefix>", contrib/migrate's
// convention for a library instance, so two prefixed instances in one
// database never share ledger rows.
const (
	// CoreOwner is the owner of the core's tables.
	CoreOwner = "ubgo/auth"
	// PluginOwnerPrefix starts the owner of a plugin's tables.
	PluginOwnerPrefix = "ubgo/auth/plugin/"
)

// CoreGeneration is the generation of the core's declared tables: 1 for
// the shape the numbered migrations up to 0010_sweep_run left, 2 for the naming
// convention (plural tables, <type>_<columns> index and unique names,
// naming.go). Raise it
// with every change to coreTables; migratetest.Generations fails the test
// that forgets.
const CoreGeneration = 2

// PluginBaseGeneration is the generation of a plugin's contribution when the
// plugin declares none (a plugin with only columns on auth_users or only
// numbered migrations, or a PluginSchema with Generation 0): 2 since the naming
// convention renamed auth_user, which every such plugin's columns extend, so its
// recorded state changed with the core's.
const PluginBaseGeneration = 2

// instance is "@<prefix>" under WithTablePrefix, else empty.
func (a *Auth) instance() string {
	if a.tablePrefix == "" {
		return ""
	}
	return "@" + a.tablePrefix
}

// CoreOwnerName is the ledger owner of this instance's core tables.
func (a *Auth) CoreOwnerName() string { return CoreOwner + a.instance() }

// PluginOwnerName is the ledger owner of plugin's tables in this instance.
func (a *Auth) PluginOwnerName(plugin string) string {
	return PluginOwnerPrefix + plugin + a.instance()
}

// SchemaDeclarer is a plugin that declares its own tables, the auto-mode
// replacement for Migrator. Schema returns the plugin's tables as they stand,
// for engine, in t, the app's column types; the core renders each
// TableSchema into the engine's CREATE TABLE under the table's real name, so
// a plugin writes no SQL. A plugin's columns on auth_users stay
// ColumnExtensions (ColumnExtender), which the core hands to auto mode as
// the plugin's extension of that table.
//
//ds:def id=core-schemadeclarer-q7m2kd5w owner=@khanakia stability=stable
type SchemaDeclarer interface {
	Schema(engine string, t SQLTypes) (PluginSchema, error)
}

// PluginSchema is what a SchemaDeclarer contributes.
//
//ds:def id=core-pluginschema-w4n8kp2d owner=@khanakia stability=stable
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

// Contributions returns every owner's contribution for the app's engine: the
// core's, then each configured plugin's that has tables, columns or
// migrations. An application that migrates its own modules with
// contrib/migrate passes them in its one migrate.Auto call, with
// MigrateConfig's Legacy entries in its Config, so every table is on one
// ledger.
//
//ds:def id=core-contributions-h3k9wq4z owner=@khanakia stability=stable
func (a *Auth) Contributions() ([]migrate.Contribution, error) {
	engine := a.Engine()
	if err := supported(engine); err != nil {
		return nil, err
	}
	t := a.typesFor(engine)
	defs, err := a.coreTables(engine)
	if err != nil {
		return nil, err
	}
	core := migrate.Contribution{Owner: a.CoreOwnerName(), Generation: CoreGeneration}
	for _, d := range defs {
		core.Tables = append(core.Tables, d.build(engine, t))
		core.Renames = append(core.Renames, d.renames(engine)...)
	}
	out := []migrate.Contribution{core}
	for _, p := range a.plugins {
		c, ok, err := a.pluginContribution(engine, t, p)
		if err != nil {
			return nil, fmt.Errorf("auth: plugin %q: %w", p.Name(), err)
		}
		if ok {
			out = append(out, c)
		}
	}
	return out, nil
}

// pluginContribution is p's contribution: its declared tables and data
// steps, or its hand-written migrations when it is still a Migrator, and its
// columns on auth_users as an extension. ok is false for a plugin with none
// of these.
func (a *Auth) pluginContribution(engine string, t SQLTypes, p Plugin) (migrate.Contribution, bool, error) {
	c := migrate.Contribution{Owner: a.PluginOwnerName(p.Name()), Generation: PluginBaseGeneration}
	has := false
	if sd, ok := p.(SchemaDeclarer); ok {
		s, err := sd.Schema(engine, t)
		if err != nil {
			return c, false, err
		}
		if s.Generation > 0 {
			c.Generation = s.Generation
		}
		for _, ts := range s.Tables {
			d, err := a.schemaTable(engine, t, ts)
			if err != nil {
				return c, false, err
			}
			c.Tables = append(c.Tables, d.build(engine, t))
			c.Renames = append(c.Renames, d.renames(engine)...)
		}
		c.Statements = s.Statements
		has = len(c.Tables) > 0 || len(c.Statements) > 0
	} else if ms, ok, err := a.pluginMigrations(engine, p); ok {
		if err != nil {
			return c, false, err
		}
		for _, m := range ms {
			if m.Owner != p.Name() {
				return c, false, fmt.Errorf("ships a migration owned by %q", m.Owner)
			}
			c.Migrations = append(c.Migrations, migrate.Migration{Owner: c.Owner, Name: m.Name, Script: m.script()})
		}
		has = len(c.Migrations) > 0
	}
	ext, err := a.extensionColumns(engine, p.Name())
	if err != nil {
		return c, false, err
	}
	if len(ext.cols) > 0 {
		x := migrate.TableExtension{Table: ext.t, Columns: ext.specs()}
		for _, ix := range ext.indexes {
			x.Indexes = append(x.Indexes, ix.build(engine, ext.t))
			if ix.was != "" && ix.was != ix.name {
				c.Renames = append(c.Renames, migrate.RenameIndex(ix.build(engine, ext.t), ix.was))
			}
		}
		c.Extend = append(c.Extend, x)
		has = true
	}
	return c, has, nil
}

// script is m's statements as a contrib/migrate script, each run in the
// migration's transaction where the engine has transactional DDL, as auth's
// own runner ran them.
func (m Migration) script() ddl.Script {
	s := make(ddl.Script, 0, len(m.Statements))
	for _, st := range m.Statements {
		s = append(s, ddl.Statement{SQL: st, Transactional: true})
	}
	return s
}

// MigrateConfig is the contrib/migrate configuration Migrate runs with: the
// app's dialect, the ledger table (WithMigrationLedger, by default
// DefaultLedgerTable under the table prefix, so two prefixed instances keep
// separate ledgers), the migration lock (WithMigrationLock) and, in Legacy,
// the ledger every release before the switch kept, <prefix>auth_migrations,
// adopted owner by owner. An application that runs one migrate.Auto for its
// whole database copies Legacy into its own Config and keeps its own ledger.
//
//ds:def id=core-migrateconfig-6vq2nw8d owner=@khanakia stability=stable
func (a *Auth) MigrateConfig() (migrate.Config, error) {
	legacy, err := a.LegacyLedgers()
	if err != nil {
		return migrate.Config{}, err
	}
	return migrate.Config{
		Dialect: a.cfg.Dialect,
		Ledger:  migrate.LedgerConfig{Table: a.ledgerTable, Lock: a.migrationLock},
		Legacy:  legacy,
		Clock:   a.now,
	}, nil
}

// LegacyLedgers is one migrate.LegacyLedger per owner of this configuration
// whose rows the old ledger, <prefix>auth_migrations, may hold. Each reads
// the old table (never written again), turns each row into the row the
// central ledger records, after checking its checksum against the migration
// as the release ran it, and names the owner's numbered migrations in Known
// (except for a plugin still on Migrator, whose migrations are still listed
// and adopted as they are). A row of a configuration the app no longer has
// (an identity index of a mode it changed, a column it removed) is left
// unadopted: what it made is either declared now or reported as left in
// place. On MySQL with the default lock each entry also carries the old
// server-wide lock name, taken only where the old ledger exists, so a
// numbered release starting there waits for the switch (legacyLockConfig).
//
//ds:def id=core-legacyledgers-p8x3vk2q owner=@khanakia stability=stable
func (a *Auth) LegacyLedgers() ([]migrate.LegacyLedger, error) {
	engine := a.Engine()
	if err := supported(engine); err != nil {
		return nil, err
	}
	table := a.TableName(TableMigrations)
	hist, err := a.legacyHistory(engine)
	if err != nil {
		return nil, err
	}
	owners := make([]string, 0, len(hist))
	for o := range hist {
		owners = append(owners, o)
	}
	sort.Strings(owners)
	// Core first, then plugins in name order.
	sort.SliceStable(owners, func(i, j int) bool { return owners[i] == a.CoreOwnerName() && owners[j] != a.CoreOwnerName() })
	// Every entry carries the same lock; contrib/migrate takes it once.
	legacyLock := a.legacyLockConfig()
	out := make([]migrate.LegacyLedger, 0, len(owners))
	for _, owner := range owners {
		h := hist[owner]
		l := migrate.LegacyLedger{Table: table, Owner: owner, Translate: a.translator(owner, h), Lock: legacyLock}
		if h.known {
			for _, m := range h.byName {
				l.Known = append(l.Known, migrate.Migration{Owner: owner, Name: m.Name, Script: m.script()})
			}
			sort.Slice(l.Known, func(i, j int) bool { return l.Known[i].Name < l.Known[j].Name })
		}
		out = append(out, l)
	}
	return out, nil
}

// ownerHistory is one new owner's numbered migrations as the old ledger
// recorded them: by name, the old owners whose rows are its, and whether
// they are its Known list.
type ownerHistory struct {
	byName map[string]Migration
	// from is every old owner name whose rows map to this owner.
	from map[string]bool
	// derived is the configuration-derived name prefixes the old owners
	// wrote: a row of one of them that this configuration no longer makes
	// is left unadopted.
	derived []string
	known   bool
}

// legacyFormer is the owner Translate gives a row of a configuration the app
// no longer has; no LegacyLedger names it, so the row stays in the old table
// only.
const legacyFormer = "ubgo/auth/former-configuration"

// translator turns rows of the old ledger into rows of owner: rows of the
// old owners in h, checked against the frozen migration of the same name.
func (a *Auth) translator(owner string, h ownerHistory) func(migrate.LegacyRow) (migrate.LegacyRow, error) {
	return func(r migrate.LegacyRow) (migrate.LegacyRow, error) {
		identity := strings.HasPrefix(r.Name, identityIndexMigrationPrefix)
		if !(h.from[r.Owner] && !identity) && !(identity && h.from[identityOwner(r.Owner)]) {
			return migrate.LegacyRow{Owner: "auth-legacy:" + r.Owner, Name: r.Name, Checksum: r.Checksum, AppliedAt: r.AppliedAt}, nil
		}
		m, ok := h.byName[r.Name]
		if !ok {
			for _, p := range h.derived {
				if strings.HasPrefix(r.Name, p) {
					return migrate.LegacyRow{Owner: legacyFormer, Name: r.Owner + "/" + r.Name, Checksum: r.Checksum, AppliedAt: r.AppliedAt}, nil
				}
			}
			// A numbered migration this release does not know: kept under the
			// owner, so Known reports it as a newer release's.
			return migrate.LegacyRow{Owner: owner, Name: r.Name, Checksum: r.Checksum, AppliedAt: legacyTime(r.AppliedAt)}, nil
		}
		if m.Checksum() != r.Checksum {
			return migrate.LegacyRow{}, fmt.Errorf("%w: %s/%s in %s", ErrChecksumMismatch, r.Owner, r.Name, a.TableName(TableMigrations))
		}
		return migrate.LegacyRow{Owner: owner, Name: r.Name, Checksum: migrate.Checksum(m.script()), AppliedAt: legacyTime(r.AppliedAt)}, nil
	}
}

// legacyTime is the old ledger's applied_at (time.DateTime, UTC) in RFC
// 3339, the layout the central ledger writes; a value in neither layout is
// passed on for contrib/migrate to refuse.
func legacyTime(s string) string {
	if t, err := time.Parse(ledgerTimeLayout, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return s
}

// WithMigrationLedger names the central ledger table Migrate,
// MigrationStatus, UnknownMigrations, CheckSchema and Orphans use. The
// default is contrib/migrate's DefaultLedgerTable, "sqlb_migrations", under
// WithTablePrefix. An application that runs one migrate.Auto for its whole
// database with a ledger of another name (Config.Ledger.Table) passes that
// name here, so auth's status and checks read the ledger its Auto writes.
// The name is used as it is, without the prefix; New refuses one that is
// not a plain identifier with ErrBadTableName.
//
//ds:def id=opt-withmigrationledger-5kw8qz3n owner=@khanakia stability=stable
func WithMigrationLedger(table string) Option {
	return func(s *settings) { s.migrationLedger = table }
}

// resolveLedgerTable sets ledgerTable from WithMigrationLedger, or the
// default under the table prefix.
func (a *Auth) resolveLedgerTable(table string) error {
	if table == "" {
		a.ledgerTable = a.tablePrefix + migrate.DefaultLedgerTable
		return nil
	}
	if !tableIdentPattern.MatchString(table) {
		return fmt.Errorf("%w: WithMigrationLedger %q", ErrBadTableName, table)
	}
	a.ledgerTable = table
	return nil
}

// userTableRef is the core's auth_users under its real name, for extensions.
func (a *Auth) userTableRef() sqlb.Table { return sqlb.Table{Name: a.TableName(TableUser)} }
