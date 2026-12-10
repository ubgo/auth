package organization

import "github.com/ubgo/auth"

// teamTable is auth_org_teams, declared under Teams: one row is one team of an
// organization, its name, and when it was made and last changed.
func (p *Plugin) teamTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableTeam,
		Type:  "AuthOrgTeam",
		Was:   formerTableNameTeam,
		ID:    ColTeamID,
		// The WithFields columns of this table follow its own.
		Columns: append([]auth.SchemaColumn{
			{Name: ColTeamOrgID, Type: auth.ColumnID},
			{Name: ColTeamName, Type: auth.ColumnShortText},
			{Name: ColTeamCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColTeamUpdatedAt, Type: auth.ColumnTimestamp},
		}, p.teamFields().columns()...),
	}
}
