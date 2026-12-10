package auth

import (
	"fmt"
	"strings"

	"github.com/ubgo/sqlb"
)

// The numbered migrations every release before the switch to auto mode ran,
// kept as history only. They are FROZEN: each statement is exactly what the
// last numbered release (v0.1.15) wrote for a given engine, column types and
// table names, because a database those releases migrated recorded its
// checksum in <prefix>auth_migrations, and adoption checks every row against
// the statements here before it records the row as a baseline in the central
// ledger (LegacyLedgers). Nothing runs them any more: the tables are declared
// in schema_core.go and created or changed by contrib/migrate's auto mode.
// Never edit a statement here, and never add a migration: a change to a
// table is a change to its declaration and a raised generation.

// legacyCoreMigrations is the numbered migrations that created the core
// tables, frozen as they ran (see the file comment). Written per engine rather than
// through a portable builder, because primary keys, foreign keys and partial
// indexes are engine constructs in sqlb today; the column names come from the
// same constants the queries use, and the integration tests run every core
// query against the result on all three engines, which is what catches drift.
// engine is one supported() accepts; Migrations checks that first. Every
// table is written under its real name (TableName).
func (a *Auth) legacyCoreMigrations(engine string) []Migration {
	t := a.typesFor(engine)
	ine := "IF NOT EXISTS "
	user, identity, session, verification, code := a.FormerTableName(TableUser), a.FormerTableName(TableIdentity), a.FormerTableName(TableSession), a.FormerTableName(TableVerification), a.FormerTableName(TableCode)
	// mysqlIdx declares a table's indexes inside its CREATE TABLE: MySQL has
	// no CREATE INDEX IF NOT EXISTS. The other engines get them as separate
	// statements below.
	mysqlIdx := func(table sqlb.Table) string {
		if engine != EngineMySQL {
			return ""
		}
		var b strings.Builder
		for _, i := range coreIndexes {
			if i.table.Name == table.Name {
				b.WriteString(", INDEX " + a.formerCoreIndexName(i) + " (" + i.cols + ")")
			}
		}
		return b.String()
	}

	st := []string{
		"CREATE TABLE " + ine + user + " (" +
			ColUserID + " " + t.ID + " NOT NULL PRIMARY KEY, " +
			ColUserName + " " + t.Text + " NOT NULL DEFAULT '', " +
			ColUserImage + " " + t.Long + " NOT NULL DEFAULT '', " +
			ColUserCreatedAt + " " + t.Timestamp + " NOT NULL, " +
			ColUserUpdatedAt + " " + t.Timestamp + " NOT NULL)" + t.TableSuffix,

		"CREATE TABLE " + ine + identity + " (" +
			ColIdentityID + " " + t.ID + " NOT NULL PRIMARY KEY, " +
			ColIdentityUserID + " " + t.ID + " NOT NULL, " +
			ColIdentityKind + " " + t.Key + " NOT NULL, " +
			ColIdentityValue + " " + t.Value + " NOT NULL, " +
			ColIdentityValueRaw + " " + t.Value + " NOT NULL DEFAULT '', " +
			ColIdentityVerifiedAt + " " + t.Timestamp + " NULL, " +
			ColIdentityIsPrimary + " " + t.Bool + " NOT NULL DEFAULT FALSE, " +
			ColIdentityScopeID + " " + t.Key + " NULL, " +
			ColIdentityCreatedAt + " " + t.Timestamp + " NOT NULL" + mysqlIdx(TableIdentity) + ")" + t.TableSuffix,

		"CREATE TABLE " + ine + session + " (" +
			ColSessionID + " " + t.ID + " NOT NULL PRIMARY KEY, " +
			ColSessionUserID + " " + t.ID + " NOT NULL, " +
			ColSessionTokenHash + " " + t.Hash + " NOT NULL UNIQUE, " +
			ColSessionExpiresAt + " " + t.Timestamp + " NOT NULL, " +
			ColSessionLastSeenAt + " " + t.Timestamp + " NOT NULL, " +
			ColSessionIP + " " + t.Text + " NOT NULL DEFAULT '', " +
			ColSessionUserAgent + " " + t.Long + " NOT NULL DEFAULT '', " +
			ColSessionCreatedAt + " " + t.Timestamp + " NOT NULL, " +
			ColSessionFactorPending + " " + t.Bool + " NOT NULL DEFAULT FALSE, " +
			ColSessionImpersonator + " " + t.ID + " NULL, " +
			ColSessionTransient + " " + t.Bool + " NOT NULL DEFAULT FALSE" + mysqlIdx(TableSession) + ")" + t.TableSuffix,

		"CREATE TABLE " + ine + verification + " (" +
			ColVerificationID + " " + t.ID + " NOT NULL PRIMARY KEY, " +
			ColVerificationIdentifier + " " + t.Key + " NOT NULL, " +
			ColVerificationPurpose + " " + t.Key + " NOT NULL, " +
			ColVerificationTokenHash + " " + t.Hash + " NOT NULL UNIQUE, " +
			ColVerificationExpiresAt + " " + t.Timestamp + " NOT NULL, " +
			ColVerificationConsumedAt + " " + t.Timestamp + " NULL, " +
			ColVerificationMeta + " " + t.Long + " NOT NULL DEFAULT '', " +
			ColVerificationCreatedAt + " " + t.Timestamp + " NOT NULL" + mysqlIdx(TableVerification) + ")" + t.TableSuffix,
	}
	st = append(st, "CREATE TABLE "+ine+code+" ("+
		colCodeID+" "+t.ID+" NOT NULL PRIMARY KEY, "+
		colCodeSubject+" "+t.Value+" NOT NULL, "+
		colCodePurpose+" "+t.Key+" NOT NULL, "+
		colCodeHash+" "+t.Hash+" NOT NULL, "+
		colCodeAttempts+" "+t.Int+" NOT NULL DEFAULT 0, "+
		colCodeExpiresAt+" "+t.Timestamp+" NOT NULL, "+
		colCodeCreatedAt+" "+t.Timestamp+" NOT NULL"+mysqlIdx(TableCode)+")"+t.TableSuffix)
	if engine != EngineMySQL {
		for _, i := range coreIndexes {
			st = append(st, "CREATE INDEX "+ine+a.formerCoreIndexName(i)+" ON "+a.FormerTableName(i.table)+" ("+i.cols+")")
		}
	}
	return []Migration{
		{Owner: CorePluginName, Name: coreTablesMigrationName, Statements: st},
		// A second migration rather than wider CREATE TABLEs: the first one's
		// checksum is in every deployed ledger, and changing its statements
		// would stop Migrate with ErrChecksumMismatch everywhere.
		{Owner: CorePluginName, Name: sessionLifetimesMigrationName, Statements: []string{
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionIdleSeconds + " " + t.Int + " NOT NULL DEFAULT 0",
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionRefreshSeconds + " " + t.Int + " NOT NULL DEFAULT 0",
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionMaxExpiresAt + " " + t.Timestamp + " NULL",
			"ALTER TABLE " + user + " ADD COLUMN " + ColUserSessionsValidAfter + " " + t.Timestamp + " NULL",
		}},
		{Owner: CorePluginName, Name: sessionRevokedMigrationName, Statements: []string{
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionRevokedAt + " " + t.Timestamp + " NULL",
		}},
		{Owner: CorePluginName, Name: sessionDataMigrationName, Statements: []string{
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionData + " " + t.Doc + " NULL",
		}},
		{Owner: CorePluginName, Name: codeSealedMigrationName, Statements: []string{
			"ALTER TABLE " + code + " ADD COLUMN " + colCodeSealed + " " + t.Long + " NULL",
		}},
		{Owner: CorePluginName, Name: sessionReauthMigrationName, Statements: []string{
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionReauthenticatedAt + " " + t.Timestamp + " NULL",
		}},
		{Owner: CorePluginName, Name: sessionTasksMigrationName, Statements: []string{
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionTasks + " " + t.Text + " NOT NULL DEFAULT ''",
		}},
		{Owner: CorePluginName, Name: sessionPreviousTokenMigrationName, Statements: []string{
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionPreviousTokenHash + " " + t.Hash + " NULL",
			"ALTER TABLE " + session + " ADD COLUMN " + ColSessionPreviousValidUntil + " " + t.Timestamp + " NULL",
			"CREATE INDEX " + a.FormerTableName(TableSession) + indexSuffixPreviousToken + " ON " + session + " (" + ColSessionPreviousTokenHash + ")",
		}},
	}
}

// Names of the core's migrations. They are ledger keys, so they never change.
const (
	coreTablesMigrationName = "0001_core_tables"
	// sessionLifetimesMigrationName adds the per-session lifetime columns and
	// auth_user.sessions_valid_after (the sessions build, 2026-09-30).
	sessionLifetimesMigrationName = "0003_session_lifetimes"
	// sessionRevokedMigrationName adds auth_session.revoked_at for
	// WithSessionArchive (round 2 of the feature work, 2026-10-02).
	sessionRevokedMigrationName = "0004_session_revoked_at"
	// sessionDataMigrationName adds auth_session.data for per-session app
	// data (owner decision, 2026-10-03).
	sessionDataMigrationName = "0005_session_data"
	// codeSealedMigrationName adds auth_code.code_sealed for reusable
	// generated codes (CodeOptions.Reuse with Generate, round 20,
	// 2026-10-07).
	codeSealedMigrationName = "0006_code_sealed"
	// sessionReauthMigrationName adds auth_session.reauthenticated_at, so a
	// session becomes fresh again without a new sign-in (Reauthenticate,
	// 2026-10-12).
	sessionReauthMigrationName = "0007_session_reauthenticated_at"
	// sessionTasksMigrationName adds auth_session.pending_tasks for session
	// tasks (SessionTasker, 2026-10-13).
	sessionTasksMigrationName = "0008_session_tasks"
	// sessionPreviousTokenMigrationName adds the previous token hash and its
	// grace end for WithTokenRotation's reuse detection (2026-10-13).
	sessionPreviousTokenMigrationName = "0009_session_previous_token"
)

// legacyIdentityIndexMigration enforced one kind's uniqueness.
//
// Postgres and SQLite get a partial unique index: WHERE kind = '<kind>', plus
// verified_at IS NOT NULL when only verified rows must be unique. MySQL has no
// partial index, so it gets a stored generated column that holds the value
// only for rows that must be unique and NULL otherwise, with a plain unique
// index on it; NULLs never collide, which gives the same rule.
//
// The migration's name encodes the mode, so changing a kind from "unique among
// verified" to "unique among all" is a new migration and not an edited one.
// The name is a ledger key and stays the same whatever the table is called;
// the index and the table in the statements take their real names.
func (a *Auth) legacyIdentityIndexMigration(engine, owner string, k IdentifierKind) Migration {
	mode := uniqueMode(k)
	name := "0000_identity_unique_" + string(k.Name) + "_" + mode
	idxName := a.formerIdentityIndexName(k)
	identity := a.FormerTableName(TableIdentity)
	cond := ColIdentityKind + " = '" + string(k.Name) + "'"
	if k.UniqueOnlyVerified {
		cond += " AND " + ColIdentityVerifiedAt + " IS NOT NULL"
	}
	cols := ColIdentityValue
	if k.ScopedByTenant {
		cols = ColIdentityScopeID + ", " + ColIdentityValue
	}

	if engine == EngineMySQL {
		gen := string(k.Name) + "_" + mode + "_uniq_value"
		t := a.typesFor(engine)
		keyCols := gen
		if k.ScopedByTenant {
			keyCols = ColIdentityScopeID + ", " + gen
		}
		return Migration{Owner: owner, Name: name, Statements: []string{
			"ALTER TABLE " + identity + " ADD COLUMN " + gen + " " + t.Value +
				" GENERATED ALWAYS AS (CASE WHEN " + cond + " THEN " + ColIdentityValue + " END) STORED",
			"CREATE UNIQUE INDEX " + idxName + " ON " + identity + " (" + keyCols + ")",
		}}
	}
	return Migration{Owner: owner, Name: name, Statements: []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS " + idxName + " ON " + identity + " (" + cols + ") WHERE " + cond,
	}}
}

// legacyColumnMigration added one plugin column to a core table. c.Type is one of
// ColumnTypeValues: New refuses any other (collectColumns). c.Table is the
// table's label: the migration name keeps it, as a ledger key must, and the
// statements take the real name.
func (a *Auth) legacyColumnMigration(engine string, c ColumnExtension) Migration {
	t := a.typesFor(engine)
	table := a.TableNameAs(TableUser, formerUserLabel)
	var typ string
	switch c.Type {
	case ColumnText:
		typ = t.Value
	case ColumnTimestamp:
		typ = t.Timestamp
	case ColumnBool:
		typ = t.Bool
	case ColumnInt:
		typ = t.Int
	}
	def := ""
	if c.Default != "" {
		def = " DEFAULT " + c.Default
	}
	null := " NOT NULL"
	if c.Nullable {
		null = " NULL"
	}
	st := []string{"ALTER TABLE " + table + " ADD COLUMN " + c.Name + " " + typ + null + def}
	if c.Unique {
		st = append(st, "CREATE UNIQUE INDEX "+a.formerColumnKeyIndexName(c)+" ON "+table+" ("+c.Name+")")
	}
	return Migration{Owner: c.owner, Name: "0000_column_" + formerUserLabel + "_" + c.Name, Statements: st}
}

// rateLimitMigration creates the table of the database rate store, under its
// real name.
func (a *Auth) legacyRateLimitMigration(engine string) Migration {
	t := a.typesFor(engine)
	return Migration{Owner: CorePluginName, Name: rateLimitMigrationName, Statements: []string{
		"CREATE TABLE IF NOT EXISTS " + a.FormerTableName(TableRateLimit) + " (" +
			colRateKeyHash + " " + t.Hash + " NOT NULL PRIMARY KEY, " +
			colRateHits + " " + t.Int + " NOT NULL, " +
			colRateExpiresAt + " " + t.Timestamp + " NOT NULL)" + t.TableSuffix,
	}}
}

// outboxMigration creates the outbox table under its real name.
func (a *Auth) legacyOutboxMigration(engine string) Migration {
	t := a.typesFor(engine)
	return Migration{Owner: CorePluginName, Name: outboxMigrationName, Statements: []string{
		"CREATE TABLE IF NOT EXISTS " + a.FormerTableName(TableDeliveryOutbox) + " (" +
			colOutboxID + " " + t.ID + " NOT NULL PRIMARY KEY, " +
			colOutboxPayload + " " + t.Doc + " NOT NULL, " +
			colOutboxAttempts + " " + t.Int + " NOT NULL, " +
			colOutboxNextAttemptAt + " " + t.Timestamp + " NOT NULL, " +
			colOutboxCreatedAt + " " + t.Timestamp + " NOT NULL)" + t.TableSuffix,
	}}
}

// sweepRunMigration creates auth_sweep_run under its real name.
func (a *Auth) legacySweepRunMigration(engine string) Migration {
	t := a.typesFor(engine)
	return Migration{Owner: CorePluginName, Name: sweepRunMigrationName, Statements: []string{
		"CREATE TABLE IF NOT EXISTS " + a.FormerTableName(TableSweepRun) + " (" +
			colSweepRunName + " " + t.Key + " NOT NULL PRIMARY KEY, " +
			colSweepRunLastRanAt + " " + t.Timestamp + " NOT NULL, " +
			colSweepRunDeleted + " " + t.Int + " NOT NULL, " +
			colSweepRunCounts + " " + t.Doc + " NOT NULL)" + t.TableSuffix,
	}}
}

// legacyMigrationList is every numbered migration the old ledger may hold
// for this configuration, in the order the last numbered release applied
// them: the core's (the optional rate limit, outbox and sweep tables
// included, which that release ran only with their options), then for each
// plugin in list order its identity indexes, its column extensions and its
// own migrations, then the app's columns. Owner is the name the old ledger
// recorded.
func (a *Auth) legacyMigrationList(engine string) ([]Migration, error) {
	out := a.legacyCoreMigrations(engine)
	out = append(out, a.legacyRateLimitMigration(engine), a.legacyOutboxMigration(engine), a.legacySweepRunMigration(engine))
	for _, p := range a.plugins {
		if prov, ok := p.(IdentifierProvider); ok {
			for _, k := range prov.Identifiers() {
				if k.Unique {
					out = append(out, a.legacyIdentityIndexMigration(engine, p.Name(), k))
				}
			}
		}
		for _, c := range a.columns {
			if c.owner == p.Name() {
				out = append(out, a.legacyColumnMigration(engine, c))
			}
		}
		ms, _, err := a.pluginHistory(engine, p)
		if err != nil {
			return nil, fmt.Errorf("auth: plugin %q: %w", p.Name(), err)
		}
		for _, m := range ms {
			if m.Owner != p.Name() {
				return nil, fmt.Errorf("auth: plugin %q ships a migration owned by %q", p.Name(), m.Owner)
			}
		}
		out = append(out, ms...)
	}
	for _, c := range a.columns {
		if c.owner == AppName {
			out = append(out, a.legacyColumnMigration(engine, c))
		}
	}
	return out, nil
}

// pluginHistory is p's numbered migrations: a SchemaDeclarer's frozen
// History, or the migrations a Migrator still lists (listed is true).
func (a *Auth) pluginHistory(engine string, p Plugin) (ms []Migration, listed bool, err error) {
	if sd, ok := p.(SchemaDeclarer); ok {
		s, err := sd.Schema(engine, a.typesFor(engine))
		return s.History, false, err
	}
	ms, ok, err := a.pluginMigrations(engine, p)
	return ms, ok, err
}

// legacyHistory groups legacyMigrationList by the owner that now holds each
// migration's rows: the core takes its own, the app's columns and every
// identity index (the identifier's plugin recorded it; the core declares the
// index now), each plugin the rest of its rows. A plugin still on Migrator
// lists its migrations, so its rows are adopted without a Known list.
func (a *Auth) legacyHistory(engine string) (map[string]ownerHistory, error) {
	list, err := a.legacyMigrationList(engine)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, p := range a.plugins {
		if _, isDeclarer := p.(SchemaDeclarer); !isDeclarer {
			if _, ok, _ := a.pluginMigrations(engine, p); ok {
				listed[p.Name()] = true
			}
		}
	}
	out := map[string]ownerHistory{}
	core := a.CoreOwnerName()
	add := func(owner, from string, m *Migration) {
		h, ok := out[owner]
		if !ok {
			h = ownerHistory{byName: map[string]Migration{}, from: map[string]bool{}, known: true}
		}
		h.from[from] = true
		if m != nil {
			h.byName[m.Name] = *m
		}
		out[owner] = h
	}
	add(core, CorePluginName, nil)
	add(core, AppName, nil)
	for i := range list {
		m := &list[i]
		switch {
		case m.Owner == CorePluginName || m.Owner == AppName:
			add(core, m.Owner, m)
		case strings.HasPrefix(m.Name, identityIndexMigrationPrefix):
			add(core, identityOwner(m.Owner), m)
		default:
			owner := a.PluginOwnerName(m.Owner)
			add(owner, m.Owner, m)
			if listed[m.Owner] {
				h := out[owner]
				h.known = false
				out[owner] = h
			}
		}
	}
	for o, h := range out {
		h.derived = []string{columnMigrationPrefix}
		if o == core {
			h.derived = append(h.derived, identityIndexMigrationPrefix)
		}
		out[o] = h
	}
	return out, nil
}

// identityOwner marks the old owner of an identity index row: the plugin
// that registered the kind recorded it, and the core declares the index now,
// so the core's translator takes such rows of that plugin, and only those.
func identityOwner(plugin string) string { return plugin + "\x00identity" }
