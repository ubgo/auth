package organization

import "github.com/ubgo/auth"

// roleTable is auth_org_roles, declared under DynamicRoles: one row is one
// role an organization created at run time, its name and permissions, and
// when it was made and last changed.
func (p *Plugin) roleTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableRole,
		Type:  "AuthOrgRole",
		Was:   formerTableNameRole,
		ID:    ColRoleID,
		// The WithFields columns of this table follow its own.
		Columns: append([]auth.SchemaColumn{
			{Name: ColRoleOrgID, Type: auth.ColumnID},
			{Name: ColRoleName, Type: auth.ColumnKey},
			{Name: ColRolePermission, Type: auth.ColumnDoc},
			{Name: ColRoleCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColRoleUpdatedAt, Type: auth.ColumnTimestamp},
		}, p.roleFields().columns()...),
		Uniques: []auth.SchemaUnique{
			// A role name is unique within an organization.
			{Columns: []string{ColRoleOrgID, ColRoleName}},
		},
	}
}
