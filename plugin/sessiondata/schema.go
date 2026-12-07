package sessiondata

import (
	"strings"

	"github.com/ubgo/auth"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_session_data as its one numbered migration made it,
// keyed by the session id, for contrib/migrate's auto mode; History is the
// frozen legacyMigrations, so a database that release migrated is adopted as
// it is.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table:      TableData,
			PrimaryKey: []string{ColSessionID},
			Columns: []auth.SchemaColumn{
				{Name: ColSessionID, Type: auth.ColumnID},
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColData, Type: auth.ColumnDoc},
				{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
				{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			},
			Indexes: []auth.SchemaIndex{{Name: strings.TrimPrefix(indexUserSuffix, "_"), Columns: []string{ColUserID}}},
		}},
		History: history,
	}, nil
}
