package auth

import (
	"strings"

	"github.com/ubgo/sqlb"
)

// Names as ent generates them. Every table the library declares is named the
// way entgo.io/ent names the table of a type, so an app that later moves its
// schema to ent keeps the database it has. The type of a table is the words
// of its former singular label, each capitalised (auth_session is
// AuthSession), and:
//
//   - the table is snake_case of the plural of the type, through the inflect
//     rules ent uses (entc/gen Type.Table): auth_sessions, auth_identities,
//     auth_password_histories; "metadata" and "data" have no plural, so
//     auth_user_metadata and auth_session_data keep their names;
//   - an index, unique or not, over several columns is the type in lower
//     case and the columns, joined by "_" (entc/gen Type.addIndexes):
//     authsession_user_id;
//   - a unique column is ent's unique field: <table>_<column>_key on
//     Postgres and SQLite, the column's own name on MySQL
//     (dialect/sql/schema atUniqueC).
//
// Two things ent does not have are kept: under WithTablePrefix every index
// name starts with the prefix too, because Postgres keeps index names per
// schema and two prefixed instances in one schema must not share one; and a
// table RenameTable named bases its index names on that name, so renaming a
// table renames its indexes, as it always did.

// TableNameAs is the real name table t has when its label is label: the name
// RenameTable gave t, whatever the label, or label under the table prefix.
// It is for a plugin's frozen history, written when its tables had the
// labels they had then: the history renders those names, byte for byte,
// while TableName renders today's.
//
//ds:def id=core-tablenameas-7wq3nk5d owner=@khanakia stability=stable
func (a *Auth) TableNameAs(t sqlb.Table, label string) string {
	if a.renamedTables[t.Name] {
		return a.TableName(t)
	}
	return a.tablePrefix + label
}

// indexBase is the first part of every index name of table t of type
// typeName: the type in lower case under the table prefix, or, for a table
// RenameTable named, that name without its underscores.
func (a *Auth) indexBase(t sqlb.Table, typeName string) string {
	if a.renamedTables[t.Name] {
		return strings.ReplaceAll(a.TableName(t), "_", "")
	}
	return a.tablePrefix + strings.ToLower(typeName)
}

// entIndexName is ent's name for an index of table t of type typeName over
// cols: indexBase, then the columns, joined by "_".
func (a *Auth) entIndexName(t sqlb.Table, typeName string, cols ...string) string {
	return a.indexBase(t, typeName) + "_" + strings.Join(cols, "_")
}

// The core's tables under the singular labels every release before ent
// naming gave them, by today's label. The frozen history (legacy_core.go)
// renders these names, and Migrate renames each table from its former name
// (coreRenames), so a database those releases made keeps its rows.
var coreFormerLabels = map[string]string{
	TableNameUser:           "auth_user",
	TableNameIdentity:       "auth_identity",
	TableNameSession:        "auth_session",
	TableNameVerification:   "auth_verification",
	TableNameCode:           "auth_code",
	TableNameRateLimit:      "auth_rate_limit",
	TableNameDeliveryOutbox: "auth_delivery_outbox",
	TableNameSweepRun:       "auth_sweep_run",
}

// FormerTableName is the real name core table t had under the singular label
// every release before ent naming gave it (auth_user for TableUser), under
// this Auth's prefix or RenameTable: what the core's frozen history writes,
// what Migrate renames the table from, and what a plugin's frozen history
// writes when it names a core table. A table that is not the core's keeps
// its name.
//
//ds:def id=core-formertablename-3nq8wk2d owner=@khanakia stability=stable
func (a *Auth) FormerTableName(t sqlb.Table) string {
	former, ok := coreFormerLabels[t.Name]
	if !ok {
		return a.TableName(t)
	}
	return a.TableNameAs(t, former)
}

// formerUserLabel is auth_user's former label, which a ColumnExtension
// written before ent naming may still name; addColumns reads it as
// TableNameUser.
const formerUserLabel = "auth_user"

// The ent type of each core table: the words of its former label, each
// capitalised. Only the lower-case form reaches a name (indexBase).
const (
	typeUser           = "AuthUser"
	typeIdentity       = "AuthIdentity"
	typeSession        = "AuthSession"
	typeVerification   = "AuthVerification"
	typeCode           = "AuthCode"
	typeRateLimit      = "AuthRateLimit"
	typeDeliveryOutbox = "AuthDeliveryOutbox"
	typeSweepRun       = "AuthSweepRun"
)

// formerIdentityLabel is auth_identity's former label, which bounds the
// length of an identifier kind's name (maxKindNameLength) as it always did.
const formerIdentityLabel = "auth_identity"

// entIndex is a plain index of table t of type typeName over cols, under
// ent's name for it (entIndexName).
func (a *Auth) entIndex(t sqlb.Table, typeName string, cols ...string) indexDef {
	return indexDef{name: a.entIndexName(t, typeName, cols...), cols: cols}
}
