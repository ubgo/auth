package scim

import "github.com/ubgo/auth"

// tombstoneTable is auth_scim_tombstones: one row is one deleted SCIM user
// that had an externalId, naming the library user (and identity) it was
// linked to, so an identity provider that re-creates the same person (same
// connection, same externalId) gets the same account back.
func tombstoneTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableTombstone,
		Type:       "AuthScimTombstone",
		Was:        formerTableNameTombstone,
		PrimaryKey: []string{ColConnectionID, ColExternalIDKey},
		Columns: []auth.SchemaColumn{
			{Name: ColConnectionID, Type: auth.ColumnKey},
			{Name: ColExternalIDKey, Type: auth.ColumnKey},
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColIdentityID, Type: auth.ColumnID, Nullable: true},
			{Name: ColDeletedAt, Type: auth.ColumnTimestamp},
		},
	}
}
