package oauth

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 2

// Schema declares auth_accounts as its four numbered migrations left it (the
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
		Tables: []auth.TableSchema{
			accountTable(),
		},
		History: history,
	}, nil
}
