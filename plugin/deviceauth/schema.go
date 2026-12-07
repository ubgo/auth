package deviceauth

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_device_code as its one numbered migration made it,
// for contrib/migrate's auto mode; History is the frozen legacyMigrations, so
// a database that release migrated is adopted as it is. Both code hashes keep
// the unnamed UNIQUE constraints that migration wrote.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table: TableCode,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColDeviceCodeHash, Type: auth.ColumnHash},
				{Name: ColUserCodeHash, Type: auth.ColumnHash},
				{Name: ColUserID, Type: auth.ColumnID, Nullable: true},
				{Name: ColClientID, Type: auth.ColumnKey},
				{Name: ColScope, Type: auth.ColumnLong},
				{Name: ColStatus, Type: auth.ColumnKey},
				{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
				{Name: ColLastPolledAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColPollingInterval, Type: auth.ColumnInt},
				{Name: ColGrant, Type: auth.ColumnKey, Nullable: true},
				{Name: ColResource, Type: auth.ColumnLong, Nullable: true},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColDeviceCodeHash}}, {Columns: []string{ColUserCodeHash}}},
		}},
		History: history,
	}, nil
}
