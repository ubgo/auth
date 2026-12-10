package scim

import "github.com/ubgo/auth"

// groupTable is auth_scim_groups: one row is one SCIM group of one connection,
// with its displayName and externalId, each with the hash it is compared by.
func groupTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableGroup,
		Type:  "AuthScimGroup",
		Was:   formerTableNameGroup,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColConnectionID, Type: auth.ColumnKey},
			{Name: ColDisplayName, Type: auth.ColumnLong},
			{Name: ColDisplayNameKey, Type: auth.ColumnKey},
			{Name: ColExternalID, Type: auth.ColumnLong, Nullable: true},
			{Name: ColExternalIDKey, Type: auth.ColumnKey, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// A displayName is unique within a connection.
			{Columns: []string{ColConnectionID, ColDisplayNameKey}},
			// An externalId is unique within a connection.
			{Columns: []string{ColConnectionID, ColExternalIDKey}},
		},
	}
}
