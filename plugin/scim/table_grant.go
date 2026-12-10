package scim

import "github.com/ubgo/auth"

// grantTable is auth_scim_grants: one row is one role a SCIM user holds
// through one group (the role projection), with its connection and the
// library user it stands for; the key records each member, group and role
// once.
func grantTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableGrant,
		Type:       "AuthScimGrant",
		Was:        formerTableNameGrant,
		PrimaryKey: []string{ColGroupID, ColSCIMUserID, ColRole},
		Columns: []auth.SchemaColumn{
			{Name: ColConnectionID, Type: auth.ColumnKey},
			{Name: ColGroupID, Type: auth.ColumnID},
			{Name: ColSCIMUserID, Type: auth.ColumnID},
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColRole, Type: auth.ColumnKey},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
	}
}
