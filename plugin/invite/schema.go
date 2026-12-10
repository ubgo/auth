package invite

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 2

// Schema declares auth_invites and auth_invite_uses as the one numbered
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
		Tables: []auth.TableSchema{
			inviteTable(),
			inviteUseTable(),
		},
		History: history,
	}, nil
}
