package emailchallenge

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_email_challenge as its one numbered migration made it,
// for contrib/migrate's auto mode; History is the frozen legacyMigrations, so
// a database that release migrated is adopted as it is. Both token hashes
// keep the unnamed UNIQUE constraints that migration wrote.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table: TableChallenge,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColIdentifier, Type: auth.ColumnLong},
				{Name: ColApprovalHash, Type: auth.ColumnHash},
				{Name: ColBindingHash, Type: auth.ColumnHash},
				{Name: ColStatus, Type: auth.ColumnKey},
				{Name: ColName, Type: auth.ColumnShortText},
				{Name: ColScope, Type: auth.ColumnShortText},
				{Name: ColIP, Type: auth.ColumnShortText},
				{Name: ColUserAgent, Type: auth.ColumnLong},
				{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
				{Name: ColApprovedAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColApprovalHash}}, {Columns: []string{ColBindingHash}}},
		}},
		History: history,
	}, nil
}
