package oauth

import (
	"strings"

	"github.com/ubgo/auth"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_account as its four numbered migrations left it (the
// columns of 0002 to 0004 added after the first ones, in that order), for
// contrib/migrate's auto mode; History is the frozen legacyMigrations, so a
// database those releases migrated is adopted as it is. (provider, subject)
// keeps the unnamed UNIQUE constraint 0001 wrote: one provider account
// belongs to one user.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table: TableAccount,
			ID:    ColAccountID,
			Columns: []auth.SchemaColumn{
				{Name: ColAccountUserID, Type: auth.ColumnID},
				{Name: ColAccountProvider, Type: auth.ColumnKey},
				{Name: ColAccountSubject, Type: auth.ColumnKey},
				{Name: ColAccountEmail, Type: auth.ColumnText, Default: "''"},
				{Name: ColAccountCreated, Type: auth.ColumnTimestamp},
				{Name: ColAccountAccess, Type: auth.ColumnLong, Default: "''"},
				{Name: ColAccountRefresh, Type: auth.ColumnLong, Default: "''"},
				{Name: ColAccountExpires, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColAccountIDToken, Type: auth.ColumnDoc, Nullable: true},
				{Name: ColAccountScope, Type: auth.ColumnLong, Default: "''"},
				{Name: ColAccountRefreshExpires, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColAccountRefreshParams, Type: auth.ColumnDoc, Nullable: true},
			},
			Indexes: []auth.SchemaIndex{{Name: strings.TrimPrefix(accountUserIndexSuffix, "_"), Columns: []string{ColAccountUserID}}},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColAccountProvider, ColAccountSubject}}},
		}},
		History: history,
	}, nil
}
