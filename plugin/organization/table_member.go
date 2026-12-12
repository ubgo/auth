package organization

import "github.com/ubgo/auth"

// memberTable is auth_org_members: one row is one user's membership of one
// organization, with the role they hold there, when they joined and, with
// RestoreActiveOnSignIn, when they last made it a session's active one; the
// key records each membership once.
func (p *Plugin) memberTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableMember,
		Type:       "AuthOrgMember",
		Was:        formerTableNameMember,
		PrimaryKey: []string{ColMemberOrgID, ColMemberUserID},
		// The WithFields columns of this table follow its own.
		Columns: append([]auth.SchemaColumn{
			{Name: ColMemberOrgID, Type: auth.ColumnID},
			{Name: ColMemberUserID, Type: auth.ColumnID},
			{Name: ColMemberRole, Type: auth.ColumnKey},
			{Name: ColMemberJoinedAt, Type: auth.ColumnTimestamp},
		}, p.memberExtraColumns()...),
	}
}

// memberExtraColumns are the member columns after the four the table always
// has: last_active_at with RestoreActiveOnSignIn (null until the member first
// picks the organization), then the WithFields columns.
func (p *Plugin) memberExtraColumns() []auth.SchemaColumn {
	var cols []auth.SchemaColumn
	if p.restoreActive {
		cols = append(cols, auth.SchemaColumn{Name: ColMemberLastActiveAt, Type: auth.ColumnTimestamp, Nullable: true})
	}
	return append(cols, p.memberFields().columns()...)
}

// memberOwnColumns are the member table's own columns, which a WithFields
// member field may not shadow.
func (p *Plugin) memberOwnColumns() []string {
	own := []string{ColMemberOrgID, ColMemberUserID, ColMemberRole, ColMemberJoinedAt}
	if p.restoreActive {
		own = append(own, ColMemberLastActiveAt)
	}
	return own
}
