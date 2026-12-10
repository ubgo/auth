package organization

import "github.com/ubgo/auth"

// memberTable is auth_org_members: one row is one user's membership of one
// organization, with the role they hold there and when they joined; the key
// records each membership once.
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
		}, p.memberFields().columns()...),
	}
}
