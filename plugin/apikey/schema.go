package apikey

import (
	"strings"

	"github.com/ubgo/auth"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_api_key as its four numbered migrations left it (the
// columns of 0002 to 0004 added after the first ones, in that order), for
// contrib/migrate's auto mode; History is the frozen legacyMigrations, so a
// database those releases migrated is adopted as it is. The key hash keeps
// the unnamed UNIQUE constraint 0001 wrote.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table: TableKey,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColName, Type: auth.ColumnShortText},
				{Name: ColHint, Type: auth.ColumnKey},
				{Name: ColKeyHash, Type: auth.ColumnHash},
				{Name: ColScopes, Type: auth.ColumnLong},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
				{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColDisabledAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColMetadata, Type: auth.ColumnLong, Nullable: true},
				{Name: ColRateMax, Type: auth.ColumnInt, Default: "0"},
				{Name: ColRateWindow, Type: auth.ColumnInt, Default: "0"},
				{Name: ColRateCount, Type: auth.ColumnInt, Default: "0"},
				{Name: ColRateWindowStart, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColRemaining, Type: auth.ColumnInt, Nullable: true},
				{Name: ColRefillAmount, Type: auth.ColumnInt, Default: "0"},
				{Name: ColRefillInterval, Type: auth.ColumnInt, Default: "0"},
				{Name: ColLastRefillAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColConfigID, Type: auth.ColumnKey, Default: "'" + DefaultConfig + "'"},
				{Name: ColPrefix, Type: auth.ColumnKey, Nullable: true},
				{Name: ColUpdatedAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColOrganizationID, Type: auth.ColumnID, Nullable: true},
				{Name: ColPermissions, Type: auth.ColumnLong, Nullable: true},
			},
			Indexes: []auth.SchemaIndex{
				{Name: strings.TrimPrefix(keyUserIndexSuffix, "_"), Columns: []string{ColUserID}},
				{Name: strings.TrimPrefix(keyConfigIndexSuffix, "_"), Columns: []string{ColConfigID}},
				{Name: strings.TrimPrefix(keyOrgIndexSuffix, "_"), Columns: []string{ColOrganizationID}},
			},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColKeyHash}}},
		}},
		History: history,
	}, nil
}
