package scim

import "github.com/ubgo/auth"

// memberTable is auth_scim_members: one row is one SCIM user's membership of
// one group, with its connection and the library user it stands for; the key
// records each membership once.
func memberTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableMember,
		Type:       "AuthScimMember",
		Was:        formerTableNameMember,
		PrimaryKey: []string{ColGroupID, ColSCIMUserID},
		Columns: []auth.SchemaColumn{
			{Name: ColGroupID, Type: auth.ColumnID},
			{Name: ColSCIMUserID, Type: auth.ColumnID},
			{Name: ColConnectionID, Type: auth.ColumnKey},
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
	}
}
