package scim

import "github.com/ubgo/auth"

// userTable is auth_scim_users: one row is one SCIM user of one connection
// (an identity provider) and the library user and identity it provisions,
// with its userName and externalId (each with the hash it is compared by),
// whether it is active, its primary email, the SCIM resource as last written,
// and its revision, which every write is conditional on.
func userTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableUser,
		Type:  "AuthScimUser",
		Was:   formerTableNameUser,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColConnectionID, Type: auth.ColumnKey},
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColIdentityID, Type: auth.ColumnID, Nullable: true},
			{Name: ColUserName, Type: auth.ColumnLong},
			{Name: ColUserNameKey, Type: auth.ColumnKey},
			{Name: ColExternalID, Type: auth.ColumnLong, Nullable: true},
			{Name: ColExternalIDKey, Type: auth.ColumnKey, Nullable: true},
			{Name: ColActive, Type: auth.ColumnBool},
			{Name: ColPrimaryEmail, Type: auth.ColumnText},
			{Name: ColResource, Type: auth.ColumnDoc},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			{Name: ColRevision, Type: auth.ColumnInt},
		},
		Uniques: []auth.SchemaUnique{
			// A userName is unique within a connection.
			{Columns: []string{ColConnectionID, ColUserNameKey}},
			// An externalId is unique within a connection.
			{Columns: []string{ColConnectionID, ColExternalIDKey}},
			// A library user is one SCIM user per connection.
			{Columns: []string{ColConnectionID, ColUserID}},
		},
	}
}
