package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate"
	"github.com/ubgo/sqlb/render"
)

// Migration is one named change owned by the core or a plugin, as the
// releases before auto mode shipped them and as a plugin still on Migrator
// writes them.
//
// Name is its identity for ever. Every numbered migration the core and the
// built-in plugins shipped is kept frozen (Migrations), only so that an old
// ledger row can be checked against it when it is adopted; a third-party
// plugin's migrations run as its owner's hand-written migrations in
// contrib/migrate's auto mode, which records each once and reports one whose
// statements changed after it ran (MigrationStatus) instead of running it
// again.
//
//ds:def id=core-migration-jfbu8by8 owner=@khanakia stability=stable
type Migration struct {
	// Owner is CorePluginName or the name of the plugin that ships it;
	// Migrations refuses a plugin migration that names another owner.
	Owner string
	// Name orders nothing; it only identifies. Prefix it with a number, as
	// "0001_tables", so a listing reads in the order it was written.
	Name string
	// Statements run in order, one ExecContext each, written for the engine
	// the migration was generated for.
	Statements []string
}

// Migrator is a plugin that ships hand-written migrations of its own
// tables, the way every plugin did before auto mode. A new plugin declares
// its tables instead (SchemaDeclarer); a plugin that implements both is
// taken as a SchemaDeclarer. Its migrations run in auto mode as the plugin
// owner's hand-written migrations (contrib/migrate's
// Contribution.Migrations), each recorded once, and an install that ran them
// under an earlier release keeps them through adoption. The statements must
// be written for the dialect it is given; a plugin that supports an engine
// it cannot write for returns ErrEngineNotSupported.
//
// The core calls Migrations only on an initialised plugin (after Init), and
// the plugin names every table through the Auth it was given there
// (a.TableName), never by concatenating a TableName constant, because the app
// may have renamed the table (RenameTable, WithTablePrefix) and the constant
// is only its label. A migration creates no foreign key and no cascade
// (ADR-0002): a table whose rows belong to a user is listed in UserTables
// instead, and DeleteUser removes the rows.
//
//ds:def id=core-migrator-2zu9w44h owner=@khanakia stability=stable
type Migrator interface {
	Migrations(engine string) ([]Migration, error)
}

// Ledger errors.
var (
	//ds:def id=core-errchecksum-brj9fryp owner=@khanakia stability=stable
	ErrChecksumMismatch   = errors.New("auth: a migration changed after it was applied")
	ErrEngineNotSupported = errors.New("auth: engine not supported")
)

// Engine names, as sqlb reports them.
const (
	EnginePostgres = render.DialectPostgres
	EngineMySQL    = render.DialectMySQL
	EngineSQLite   = render.DialectSQLite
)

// Engine returns the engine name of the configured dialect.
func (a *Auth) Engine() string { return render.DialectName(a.cfg.Dialect) }

// Migrations returns the numbered migrations the old ledger,
// <prefix>auth_migrations, may hold for this configuration, frozen as the
// releases before the switch to auto mode ran them: the core's, the identity
// index of each unique kind, every column extension, and each plugin's own.
// Nothing runs them any more; LegacyLedgers checks each row of the old
// ledger against them once, when it adopts the row. Owner is the name the
// old ledger recorded (CorePluginName, AppName or the plugin's name), and the
// order is the one the last numbered release applied them in, the optional
// core tables included.
//
// It refuses an engine the core cannot write DDL for with
// ErrEngineNotSupported.
//
//ds:def id=core-migrations-legacy-4q8xnw2k owner=@khanakia stability=stable
func (a *Auth) Migrations() ([]Migration, error) {
	engine := a.Engine()
	if err := supported(engine); err != nil {
		return nil, err
	}
	return a.legacyMigrationList(engine)
}

// MigrationSQL returns the script that creates every table of this
// configuration on an empty database, in the order auto mode creates them
// (migrate.Install), then the migrations of any plugin still on Migrator,
// for review or for an app that applies SQL with its own tool. A database
// that already has tables is brought to its declarations by Migrate, which
// plans against what it finds.
//
//ds:def id=core-migrationsql-8w4m33nv owner=@khanakia stability=stable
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

// Checksum is a migration's identity in the old ledger: SHA-256 over each
// statement followed by a NUL byte, the algorithm every release before the
// switch recorded, against which adoption checks each old row.
func (m Migration) Checksum() string {
	h := sha256.New()
	for _, st := range m.Statements {
		h.Write([]byte(st))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// migrationLockName is the lock Migrate takes by default, the one every
// release before the switch took, so during a rolling deploy the release
// still on numbered migrations and the one on auto mode exclude each other.
const migrationLockName = "ubgo_auth_migrate"

// ledgerTimeLayout is how the old ledger wrote applied_at.
const ledgerTimeLayout = time.DateTime

// mysqlLockTimeoutSeconds is how long MySQL's GET_LOCK waits for another
// instance's Migrate or SweepIfDue to finish before giving up, unless the
// lock's Wait says otherwise.
const mysqlLockTimeoutSeconds = 60

// Migrate brings the database to every table this configuration declares,
// through contrib/migrate's auto mode: one migrate.Auto call over
// Contributions with MigrateConfig, which adopts the old ledger's rows
// first. It returns a label per change applied, "<owner>: <object>", in
// order; a second run with nothing to do returns none.
//
// Each change runs in a transaction of its own with its ledger row where the
// engine allows it, under the migration lock (WithMigrationLock), which is
// the lock every earlier release took, so a release on numbered migrations
// and this one never run at once. A failure stops the run with every change
// before it applied and recorded; the error is contrib/migrate's (ErrRefused
// for a change it will not make, ErrNotInPhase1 for the one change MySQL
// cannot make, a UNIQUE constraint added inside an existing table, and
// ErrChecksumMismatch for an old ledger row that does not match the
// migration as it ran).
//
//ds:def id=core-migrate-p4m2kwpk owner=@khanakia stability=stable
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

// autoArgs is what every auto-mode call of Migrate's takes: the config with
// the migration lock, and the contributions.
func (a *Auth) autoArgs() (migrate.Config, []migrate.Contribution, error) {
	if a.db == nil {
		return migrate.Config{}, nil, ErrNoDatabase
	}
	cfg, err := a.MigrateConfig()
	if err != nil {
		return migrate.Config{}, nil, err
	}
	cs, err := a.Contributions()
	if err != nil {
		return migrate.Config{}, nil, err
	}
	return cfg, cs, nil
}

// MigrationState is one change the database lacks, or one recorded
// migration whose script changed, for one owner.
//
//ds:def id=core-migrationstate-49ja73xz owner=@khanakia stability=stable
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

// MigrationStatus compares the database with this configuration's
// declarations without changing anything (migrate.Inspect): every pending
// change, and every recorded migration whose script changed. A database
// never migrated lists every table as pending. An owner Migrate would refuse
// is the error.
//
//ds:def id=core-migrationstatus-um9ygmfn owner=@khanakia stability=stable
func (a *Auth) MigrationStatus(ctx context.Context) ([]MigrationState, error) {
	cfg, cs, err := a.autoArgs()
	if err != nil {
		return nil, err
	}
	sts, err := migrate.Inspect(ctx, a.db, cfg, cs...)
	if err != nil {
		return nil, err
	}
	var out []MigrationState
	for _, st := range sts {
		if st.Refusal != nil {
			return out, st.Refusal
		}
		for _, c := range st.Pending {
			out = append(out, MigrationState{Owner: st.Owner, Name: c.Object})
		}
		for _, name := range st.Changed {
			out = append(out, MigrationState{Owner: st.Owner, Name: name, Applied: true, Changed: true})
		}
	}
	return out, nil
}

// SQLTypes is each engine's spelling of the few types auth tables use: the
// core declares its tables in them, renders a plugin's TableSchema in them,
// and hands them to a plugin that writes its own DDL, so every table uses the
// same spellings.
//
//ds:def id=core-sqltypes-m9pb5g5x owner=@khanakia stability=stable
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

// TypesFor returns the built-in spellings for engine. A plugin uses the
// types it is handed (SchemaDeclarer.Schema, TypedMigrator) instead, which
// carry the app's WithSQLTypes overrides.
func TypesFor(engine string) SQLTypes {
	switch engine {
	case EngineMySQL:
		// Every text column compares byte for byte (utf8mb4_bin, set on the
		// table): MySQL's default collation makes 'josé' equal 'jose' and
		// 'Ada' equal 'ada', which would merge two identities into one.
		return SQLTypes{
			ID: "VARCHAR(191)", Key: "VARCHAR(191)", Text: "VARCHAR(255)", Value: "VARCHAR(320)", Long: "VARCHAR(4096)",
			Timestamp: "DATETIME(6)", Bool: "BOOLEAN", Hash: "VARBINARY(32)", Int: "BIGINT",
			Bytes: "VARBINARY(1024)", Doc: "MEDIUMTEXT",
			TableSuffix: " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
		}
	case EngineSQLite:
		return SQLTypes{ID: "TEXT", Key: "TEXT", Text: "TEXT", Value: "TEXT", Long: "TEXT", Timestamp: "TIMESTAMP", Bool: "BOOLEAN", Hash: "BLOB", Int: "INTEGER", Bytes: "BLOB", Doc: "TEXT"}
	default:
		return SQLTypes{ID: "TEXT", Key: "TEXT", Text: "TEXT", Value: "TEXT", Long: "TEXT", Timestamp: "TIMESTAMPTZ", Bool: "BOOLEAN", Hash: "BYTEA", Int: "BIGINT", Bytes: "BYTEA", Doc: "TEXT"}
	}
}

// TypedMigrator is the upgrade of Migrator for a plugin still on
// hand-written migrations whose DDL spells every type through the SQLTypes it
// is handed, which are TypesFor(engine)
// with the app's WithSQLTypes overrides applied. When a plugin implements
// it, Migrations calls it instead of Migrator's method. New refuses
// WithSQLTypes for the app's engine while any plugin implements only
// Migrator, because that plugin's tables would silently keep the built-in
// types beside core tables that changed (a UUID user id joined to a TEXT
// one fails on Postgres).
//
//ds:def id=core-typedmigrator-5rk8wd3n owner=@khanakia stability=stable
type TypedMigrator interface {
	TypedMigrations(engine string, t SQLTypes) ([]Migration, error)
}

// WithSQLTypes overrides column types for engine, for every table the core
// declares, every plugin's declared tables and every plugin that implements
// TypedMigrator: UUID ids on
// Postgres (SQLTypes{ID: "UUID"}, with WithIDs generating UUIDs), a wider
// Long on MySQL, a dialect-compatible spelling for an
// engine that speaks one of the three (CockroachDB as Postgres, MariaDB as
// MySQL, libSQL as SQLite). Only the fields set in t change; an empty field
// keeps the built-in spelling. Called again for the same engine, the later
// call wins field by field.
//
// It cannot add a fourth engine: the core's upserts, unique-violation
// detection and index statements are written per engine, and the sqlb
// dialect renders only Postgres, MySQL and SQLite, so New refuses any other
// engine name with ErrEngineNotSupported. The override must still store
// what the core writes: an id column typed UUID needs WithIDs to generate
// UUIDs.
//
//ds:def id=opt-withsqltypes-8pz4qm2k owner=@khanakia stability=stable
func WithSQLTypes(engine string, t SQLTypes) Option {
	return func(s *settings) {
		if s.sqlTypes == nil {
			s.sqlTypes = map[string]SQLTypes{}
		}
		s.sqlTypes[engine] = t.over(s.sqlTypes[engine])
	}
}

// over returns base with every non-empty field of t in place of its own.
func (t SQLTypes) over(base SQLTypes) SQLTypes {
	pick := func(v, b string) string {
		if v != "" {
			return v
		}
		return b
	}
	return SQLTypes{
		ID: pick(t.ID, base.ID), Key: pick(t.Key, base.Key), Text: pick(t.Text, base.Text), Value: pick(t.Value, base.Value),
		Long: pick(t.Long, base.Long), Timestamp: pick(t.Timestamp, base.Timestamp), Bool: pick(t.Bool, base.Bool),
		Hash: pick(t.Hash, base.Hash), Bytes: pick(t.Bytes, base.Bytes), Doc: pick(t.Doc, base.Doc),
		Int: pick(t.Int, base.Int), TableSuffix: pick(t.TableSuffix, base.TableSuffix),
	}
}

// SQLTypes returns the column types of the app's engine: TypesFor with the
// WithSQLTypes overrides applied. A plugin reaches the same value through
// TypedMigrator.
//
//ds:def id=core-auth-sqltypes-3hq7vn5x owner=@khanakia stability=stable
func (a *Auth) SQLTypes() SQLTypes { return a.typesFor(a.Engine()) }

// typesFor is TypesFor(engine) with the app's overrides for engine. An
// override that sets Key and not ID changes ID too: before ID existed, Key
// typed every id column, and an app that overrode it then must keep the
// same DDL.
func (a *Auth) typesFor(engine string) SQLTypes {
	o := a.sqlTypes[engine]
	if o.ID == "" {
		o.ID = o.Key
	}
	return o.over(TypesFor(engine))
}

// pluginMigrations returns p's own migrations for engine, through
// TypedMigrator when p implements it, else Migrator; ok is false when p has
// none.
func (a *Auth) pluginMigrations(engine string, p Plugin) ([]Migration, bool, error) {
	if tm, ok := p.(TypedMigrator); ok {
		ms, err := tm.TypedMigrations(engine, a.typesFor(engine))
		return ms, true, err
	}
	if mg, ok := p.(Migrator); ok {
		ms, err := mg.Migrations(engine)
		return ms, true, err
	}
	return nil, false, nil
}

// checkSQLTypes refuses WithSQLTypes for an engine the core cannot write
// DDL for, and, when it overrides the app's engine, any plugin that writes
// DDL without TypedMigrator; see TypedMigrator for why.
func (a *Auth) checkSQLTypes() error {
	for engine := range a.sqlTypes {
		if err := supported(engine); err != nil {
			return fmt.Errorf("WithSQLTypes: %w", err)
		}
	}
	if _, ok := a.sqlTypes[a.Engine()]; !ok {
		return nil
	}
	for _, p := range a.plugins {
		_, typed := p.(TypedMigrator)
		if _, untyped := p.(Migrator); untyped && !typed {
			return fmt.Errorf("%w: WithSQLTypes: plugin %q writes its tables with TypesFor and would keep the built-in types; it must implement auth.TypedMigrator", ErrBadOperation, p.Name())
		}
	}
	return nil
}

// CheckEngine returns ErrEngineNotSupported for an engine the core cannot
// write migrations for. Plugins call it first in Migrations.
func CheckEngine(engine string) error { return supported(engine) }

func supported(engine string) error {
	switch engine {
	case EnginePostgres, EngineMySQL, EngineSQLite:
		return nil
	}
	return fmt.Errorf("%w: %q", ErrEngineNotSupported, engine)
}

// Suffixes of the core's secondary index names, appended to the real name of
// the table they index, so two prefixed instances in one Postgres schema,
// where index names are schema-global, never collide.
const (
	indexSuffixUser    = "_user_idx"
	indexSuffixLookup  = "_lookup_idx"
	indexSuffixSubject = "_subject_idx"
	// indexSuffixPreviousToken names the index of the rotated-token lookup
	// (WithTokenRotation), declared on auth_sessions; not in coreIndexes,
	// because the numbered releases created it in a migration of its own.
	indexSuffixPreviousToken = "_previous_token_idx"
)

// coreIndex is one secondary index of a core table: its table, the suffix of
// its name and its column list. One list feeds both the MySQL inline INDEX
// clauses and the other engines' CREATE INDEX statements, so the two cannot
// drift apart.
type coreIndex struct {
	table  sqlb.Table
	suffix string
	cols   string
}

// coreIndexes lists the core's secondary indexes in statement order.
var coreIndexes = []coreIndex{
	{TableCode, indexSuffixSubject, colCodeSubject + ", " + colCodePurpose},
	{TableIdentity, indexSuffixUser, ColIdentityUserID},
	{TableIdentity, indexSuffixLookup, ColIdentityKind + ", " + ColIdentityValue},
	{TableSession, indexSuffixUser, ColSessionUserID},
	{TableVerification, indexSuffixLookup, ColVerificationIdentifier + ", " + ColVerificationPurpose},
}

// formerCoreIndexName is the name a core index had before the naming convention, the
// one the frozen history writes and Migrate renames from.
func (a *Auth) formerCoreIndexName(i coreIndex) string { return a.FormerTableName(i.table) + i.suffix }

// coreIndexNames lists every core index's real name, for the identifier
// length check.
func (a *Auth) coreIndexNames() []string {
	return []string{
		a.conventionIndexName(TableIdentity, typeIdentity, ColIdentityUserID),
		a.conventionIndexName(TableIdentity, typeIdentity, ColIdentityKind, ColIdentityValue),
		a.conventionIndexName(TableSession, typeSession, ColSessionUserID),
		a.conventionIndexName(TableSession, typeSession, ColSessionPreviousTokenHash),
		a.conventionIndexName(TableVerification, typeVerification, ColVerificationIdentifier, ColVerificationPurpose),
		a.conventionIndexName(TableCode, typeCode, colCodeSubject, colCodePurpose),
	}
}

// The parts of an identity uniqueness index name,
// "<identity table>_<kind>_<mode>_uniq". Named because maxKindNameLength is
// derived from them: the longest mode is the one that bounds a kind name. The
// table part is the identity table's real name (identityIndexName).
const (
	identitySep         = "_"
	identityIndexSuffix = "_uniq"
	uniqueModeAll       = "all"
	uniqueModeVerified  = "verified"
	uniqueModeScoped    = "_scoped"
)

// maxIdentifierLength is the longest SQL identifier every engine keeps
// intact: Postgres truncates past 63 bytes without an error, MySQL refuses
// past 64, SQLite has no limit.
const maxIdentifierLength = 63

// maxKindNameLength is the longest kind name whose longest generated
// identifier, "auth_identity_<kind>_verified_scoped_uniq", fits
// maxIdentifierLength under the default table name. KindNamePattern alone
// allows 31 characters, which made that index name 66: Migrate failed on
// MySQL, and on Postgres two long kinds could truncate to one index name, so
// that the second "CREATE UNIQUE INDEX IF NOT EXISTS" silently created nothing
// and left the kind without its uniqueness rule. A renamed or prefixed
// identity table is checked against the same limit at New
// (checkDerivedIdentifiers).
const maxKindNameLength = maxIdentifierLength - len(formerIdentityLabel) - len(identitySep) - len(identitySep+uniqueModeVerified+uniqueModeScoped) - len(identityIndexSuffix)

// uniqueMode is the mode part of an identity uniqueness index name and of its
// migration name: which rows the kind must be unique among.
func uniqueMode(k IdentifierKind) string {
	mode := uniqueModeAll
	if k.UniqueOnlyVerified {
		mode = uniqueModeVerified
	}
	if k.ScopedByTenant {
		mode += uniqueModeScoped
	}
	return mode
}

// identityIndexName is the real name of a kind's uniqueness index.
func (a *Auth) formerIdentityIndexName(k IdentifierKind) string {
	return a.FormerTableName(TableIdentity) + identitySep + string(k.Name) + identitySep + uniqueMode(k) + identityIndexSuffix
}

// identityIndexName is the name of kind k's uniqueness index under the naming convention:
// the identity type's index base, the kind, the mode and "value"
// (authidentity_email_verified_value). The kind and mode keep the names
// apart, since every kind indexes value. It is as
// long as formerIdentityIndexName, so maxKindNameLength holds for both.
func (a *Auth) identityIndexName(k IdentifierKind) string {
	return a.indexBase(TableIdentity, typeIdentity) + identitySep + string(k.Name) + identitySep + uniqueMode(k) + identitySep + ColIdentityValue
}

// formerColumnKeyIndexName is the name a unique column extension's index had
// before the naming convention, on every engine.
func (a *Auth) formerColumnKeyIndexName(c ColumnExtension) string {
	return a.TableNameAs(TableUser, formerUserLabel) + "_" + c.Name + "_key"
}

// columnKeyIndexName is a unique column extension's index named by the naming
// convention for a unique column: <users table>_<column>_key on Postgres and SQLite, the
// column's own name on MySQL.
func (a *Auth) columnKeyIndexName(engine string, c ColumnExtension) string {
	if engine == EngineMySQL {
		return c.Name
	}
	return a.TableName(TableUser) + "_" + c.Name + "_key"
}
