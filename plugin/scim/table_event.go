package scim

import "github.com/ubgo/auth"

// eventTable is auth_scim_events: one row is one entry in a managed
// connection's event log, numbered by its sequence within the connection,
// with its type, the actor and the credential it concerns.
func eventTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableEvent,
		Type:  "AuthScimEvent",
		Was:   formerTableNameEvent,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColConnectionID, Type: auth.ColumnKey},
			{Name: ColSequence, Type: auth.ColumnInt},
			{Name: ColEventType, Type: auth.ColumnKey},
			{Name: ColActorID, Type: auth.ColumnKey},
			{Name: ColCredentialID, Type: auth.ColumnKey, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// The sequence numbers one connection's events once each.
			{Columns: []string{ColConnectionID, ColSequence}},
		},
	}
}
