package invite

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_invite and auth_invite_use as the one numbered
// migration made them, for contrib/migrate's auto mode; History is the
// frozen legacyMigrations, so a database that release migrated is adopted as
// it is. A use is keyed by invite and user, so one user uses one invite once.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table: TableInvite,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColTokenHash, Type: auth.ColumnHash},
				{Name: ColCreatedBy, Type: auth.ColumnID},
				{Name: ColEmail, Type: auth.ColumnText, Nullable: true},
				{Name: ColRole, Type: auth.ColumnShortText},
				{Name: ColMaxUses, Type: auth.ColumnInt},
				{Name: ColUses, Type: auth.ColumnInt},
				{Name: ColStatus, Type: auth.ColumnKey},
				{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColTokenHash}}},
		}, {
			Table:      TableUse,
			PrimaryKey: []string{ColUseInvite, ColUseUser},
			Columns: []auth.SchemaColumn{
				{Name: ColUseInvite, Type: auth.ColumnID},
				{Name: ColUseUser, Type: auth.ColumnID},
				{Name: ColUseAt, Type: auth.ColumnTimestamp},
			},
		}},
		History: history,
	}, nil
}
