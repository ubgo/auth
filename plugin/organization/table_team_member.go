package organization

import "github.com/ubgo/auth"

// teamMemberTable is auth_org_team_members, declared under Teams: one row is
// one user's membership of one team and when it began; the key records each
// membership once.
func teamMemberTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableTeamMember,
		Type:       "AuthOrgTeamMember",
		Was:        formerTableNameTeamMember,
		PrimaryKey: []string{ColTeamMemberTeamID, ColTeamMemberUserID},
		Columns: []auth.SchemaColumn{
			{Name: ColTeamMemberTeamID, Type: auth.ColumnID},
			{Name: ColTeamMemberUserID, Type: auth.ColumnID},
			{Name: ColTeamMemberCreatedAt, Type: auth.ColumnTimestamp},
		},
	}
}
