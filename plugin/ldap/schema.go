package ldap

import (
	"strings"

	"github.com/ubgo/auth"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_ldap_account as its one numbered migration made it,
// for contrib/migrate's auto mode; History is the frozen legacyMigrations, so
// a database that release migrated is adopted as it is. The subject keeps
// the unnamed UNIQUE constraint that migration wrote.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table: TableAccount,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColSubject, Type: auth.ColumnKey},
				{Name: ColDN, Type: auth.ColumnLong},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
				{Name: ColLastUsed, Type: auth.ColumnTimestamp},
			},
			Indexes: []auth.SchemaIndex{{Name: strings.TrimPrefix(indexUserSuffix, "_"), Columns: []string{ColUserID}}},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColSubject}}},
		}},
		History: history,
	}, nil
}
