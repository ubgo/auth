package audit

import (
	"strings"

	"github.com/ubgo/auth"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares audit_event as its four numbered migrations left it (the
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
		Tables: []auth.TableSchema{{
			Table: TableEvent,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColAt, Type: auth.ColumnTimestamp},
				{Name: ColOp, Type: auth.ColumnKey},
				{Name: ColPlugin, Type: auth.ColumnKey},
				{Name: ColTransport, Type: auth.ColumnKey},
				{Name: ColOK, Type: auth.ColumnBool},
				{Name: ColCode, Type: auth.ColumnKey},
				{Name: ColActorID, Type: auth.ColumnKey},
				{Name: ColSessionID, Type: auth.ColumnKey},
				{Name: ColSubjectID, Type: auth.ColumnKey},
				{Name: ColImpersonatorID, Type: auth.ColumnKey},
				{Name: ColIdentifier, Type: auth.ColumnText},
				{Name: ColIP, Type: auth.ColumnKey},
				{Name: ColUserAgent, Type: auth.ColumnLong},
				{Name: ColOrgID, Type: auth.ColumnKey, Default: "''"},
				{Name: ColSeverity, Type: auth.ColumnKey, Default: "'info'"},
				{Name: ColClientID, Type: auth.ColumnKey, Default: "''"},
				{Name: ColResources, Type: auth.ColumnLong, Default: "''"},
			},
			Indexes: []auth.SchemaIndex{
				{Name: strings.TrimPrefix(actorIndexSuffix, "_"), Columns: []string{ColActorID, ColAt}},
				{Name: strings.TrimPrefix(subjectIndexSuffix, "_"), Columns: []string{ColSubjectID, ColAt}},
				{Name: strings.TrimPrefix(orgIndexSuffix, "_"), Columns: []string{ColOrgID, ColAt}},
				{Name: strings.TrimPrefix(severityIndexSuffix, "_"), Columns: []string{ColSeverity, ColAt}},
			},
		}},
		History: history,
	}, nil
}
