package password

import (
	"strings"

	"github.com/ubgo/auth"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_password, keyed by the user id, and under History(n)
// auth_password_history, as the numbered migrations made them, for
// contrib/migrate's auto mode; History is the frozen legacyMigrations, so a
// database those releases migrated is adopted as it is.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	tables := []auth.TableSchema{{
		Table:      TablePassword,
		PrimaryKey: []string{ColUserID},
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColHash, Type: auth.ColumnShortText},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
		},
	}}
	if p.history > 0 {
		tables = append(tables, auth.TableSchema{
			Table: TablePasswordHistory,
			ID:    ColHistoryID,
			Columns: []auth.SchemaColumn{
				{Name: ColHistoryUserID, Type: auth.ColumnID},
				{Name: ColHistoryHash, Type: auth.ColumnShortText},
				{Name: ColHistorySeq, Type: auth.ColumnInt},
				{Name: ColHistoryCreatedAt, Type: auth.ColumnTimestamp},
			},
			Indexes: []auth.SchemaIndex{{Name: strings.TrimPrefix(historyIndexSuffix, "_"), Columns: []string{ColHistoryUserID}}},
		})
	}
	return auth.PluginSchema{Generation: Generation, Tables: tables, History: history}, nil
}
