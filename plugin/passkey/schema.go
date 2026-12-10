package passkey

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_passkey and auth_passkey_security_key, the same shape,
// as the two numbered migrations made them, for contrib/migrate's auto mode;
// History is the frozen legacyMigrations, so a database those releases
// migrated is adopted as it is. The credential id keeps the unnamed UNIQUE
// constraint each migration wrote.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{
			passkeyTable(),
			securityKeyTable(),
		},
		History: history,
	}, nil
}
