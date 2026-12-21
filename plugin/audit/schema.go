package audit

import "github.com/ubgo/auth"

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema. 3 adds actor_name to audit_events.
const Generation = 3

// Schema declares audit_events as its four numbered migrations left it (the
// columns of 0002 to 0004 added after the first ones, in that order), for
// contrib/migrate's auto mode; History is the frozen legacyMigrations, so a
// database those releases migrated is adopted as it is. With WithSink the
// events go to the sink and the plugin declares no table.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	if p.sink != nil {
		return auth.PluginSchema{Generation: Generation, History: history}, nil
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{
			eventTable(),
		},
		History: history,
	}, nil
}
