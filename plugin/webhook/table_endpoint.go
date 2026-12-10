package webhook

import "github.com/ubgo/auth"

// endpointTable is webhook_endpoints: one row is one subscriber endpoint, its
// URL and signing secret (and the previous secret during a rotation), the
// events it subscribes to, its description, and whether it is enabled or
// was disabled (and by what). The free-text columns are Doc on MySQL
// (MEDIUMTEXT) and Long elsewhere (both TEXT there): five Long columns
// (VARCHAR(4096), 16 KB each in utf8mb4) pass MySQL's 65,535-byte row limit,
// so the numbered release's table could never be created there.
func endpointTable(engine string) auth.TableSchema {
	free := auth.ColumnLong
	if engine == auth.EngineMySQL {
		free = auth.ColumnDoc
	}
	return auth.TableSchema{
		Table: TableEndpoint,
		Type:  "WebhookEndpoint",
		Was:   formerTableNameEndpoint,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColURL, Type: auth.ColumnLong},
			{Name: ColSecret, Type: free},
			{Name: ColPrevSecret, Type: free},
			{Name: ColPrevUntil, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColEvents, Type: free},
			{Name: ColDesc, Type: free},
			{Name: ColEnabled, Type: auth.ColumnBool},
			{Name: ColDisabledBy, Type: auth.ColumnKey},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
		},
	}
}
