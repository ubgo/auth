package metadata

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_user_metadata as its one numbered migration made it,
// keyed by the user id, for contrib/migrate's auto mode; History is the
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
			Table:      TableMetadata,
			PrimaryKey: []string{ColUserID},
			Columns: []auth.SchemaColumn{
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColPublic, Type: auth.ColumnDoc},
				{Name: ColPrivate, Type: auth.ColumnDoc},
				{Name: ColUnsafe, Type: auth.ColumnDoc},
				{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			},
		}},
		History: history,
	}, nil
}
