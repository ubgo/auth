package password

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 2

// Schema declares auth_passwords, keyed by the user id, and under History(n)
// auth_password_histories, as the numbered migrations made them, for
// contrib/migrate's auto mode; History is the frozen legacyMigrations, so a
// database those releases migrated is adopted as it is.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	tables := []auth.TableSchema{passwordTable()}
	if p.history > 0 {
		tables = append(tables, passwordHistoryTable())
	}
	return auth.PluginSchema{Generation: Generation, Tables: tables, History: history}, nil
}
