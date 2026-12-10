package organization

import "github.com/ubgo/sqlb"

// Former table labels: the singular label each table had before the naming convention
// (auth.TableSchema.Was). The frozen history writes the names under them,
// and Migrate renames each table from that name in place.
const (
	formerTableNameActive        = "auth_org_active"
	formerTableNameDomain        = "auth_org_domain"
	formerTableNameDomainRequest = "auth_org_domain_request"
	formerTableNameFirstOwner    = "auth_org_first_owner"
	formerTableNameFormerSlug    = "auth_org_former_slug"
	formerTableNameInvite        = "auth_org_invite"
	formerTableNameMember        = "auth_org_member"
	formerTableNameOrg           = "auth_org"
	formerTableNameRole          = "auth_org_role"
	formerTableNameTeam          = "auth_org_team"
	formerTableNameTeamMember    = "auth_org_team_member"
)

// formerLabels is every former label by today's label.
var formerLabels = map[string]string{
	TableNameActive:        formerTableNameActive,
	TableNameDomain:        formerTableNameDomain,
	TableNameDomainRequest: formerTableNameDomainRequest,
	TableNameFirstOwner:    formerTableNameFirstOwner,
	TableNameFormerSlug:    formerTableNameFormerSlug,
	TableNameInvite:        formerTableNameInvite,
	TableNameMember:        formerTableNameMember,
	TableNameOrg:           formerTableNameOrg,
	TableNameRole:          formerTableNameRole,
	TableNameTeam:          formerTableNameTeam,
	TableNameTeamMember:    formerTableNameTeamMember,
}

// formerName is the real name table t had under its former label, under
// the app's prefix or RenameTable: what the frozen history writes. A table
// that kept its label keeps its name.
func (p *Plugin) formerName(t sqlb.Table) string {
	if label, ok := formerLabels[t.Name]; ok {
		return p.core.TableNameAs(t, label)
	}
	return p.core.TableName(t)
}
