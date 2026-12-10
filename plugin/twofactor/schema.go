package twofactor

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 2

// Schema declares the plugin's four tables as its six numbered migrations
// left them (columns added by later ones after the first ones, in migration
// order), for contrib/migrate's auto mode; History is the frozen
// legacyMigrations, so a database those releases migrated is adopted as it
// is. two_factor_enabled on auth_users stays a ColumnExtension (Columns),
// which the core hands to auto mode as this plugin's extension of that table.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{
			factorTable(),
			recoveryTable(),
			deviceTable(),
			methodTable(),
		},
		History: history,
	}, nil
}
