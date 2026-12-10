package agentauth

import "github.com/ubgo/auth"

// jtiTable is auth_agent_jtis: one row is one spent JWT id, kept until the
// token expires, so each agent or host JWT authenticates once on every server
// sharing the database.
func jtiTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableJTI,
		Type:       "AuthAgentJti",
		Was:        formerTableNameJTI,
		PrimaryKey: []string{ColID},
		Columns: []auth.SchemaColumn{
			{Name: ColID, Type: auth.ColumnKey},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
		},
	}
}
