package emailchallenge

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 2

// Schema declares auth_email_challenges as its one numbered migration made it,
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
		Tables: []auth.TableSchema{
			challengeTable(),
		},
		History: history,
	}, nil
}
