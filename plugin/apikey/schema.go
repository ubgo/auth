package apikey

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema. 3 adds allowed_cidrs and
// last_used_ip to auth_api_keys. 4 makes allowed_cidrs the Doc type
// (MEDIUMTEXT on MySQL, TEXT as before on Postgres and SQLite): as a fifth
// VARCHAR(4096) in utf8mb4 it passed MySQL's 65535-byte row limit, so the
// table could not be created or extended there.
const Generation = 4

// Schema declares auth_api_keys as its four numbered migrations left it (the
// columns of 0002 to 0004 added after the first ones, in that order), for
// contrib/migrate's auto mode; History is the frozen legacyMigrations, so a
// database those releases migrated is adopted as it is. The key hash keeps
// the unnamed UNIQUE constraint 0001 wrote.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{
			keyTable(),
		},
		History: history,
	}, nil
}
