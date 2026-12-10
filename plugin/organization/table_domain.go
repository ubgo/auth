package organization

import "github.com/ubgo/auth"

// domainTable is auth_org_domains, declared under Domains: one row is one
// email domain an organization claims, its enrollment mode and the role it
// grants, its verification token, who added it, and once proved the verified
// domain and when.
func (p *Plugin) domainTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableDomain,
		Type:  "AuthOrgDomain",
		Was:   formerTableNameDomain,
		ID:    ColDomainID,
		Columns: []auth.SchemaColumn{
			{Name: ColDomainOrgID, Type: auth.ColumnID},
			{Name: ColDomainName, Type: auth.ColumnText},
			{Name: ColDomainVerified, Type: auth.ColumnText, Nullable: true},
			{Name: ColDomainEnrollment, Type: auth.ColumnKey},
			{Name: ColDomainRole, Type: auth.ColumnKey},
			{Name: ColDomainToken, Type: auth.ColumnKey},
			{Name: ColDomainCreatedBy, Type: auth.ColumnID},
			{Name: ColDomainVerifiedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColDomainCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// verified_domain is NULL until proved, so many organizations
			// may claim a domain and only the first to prove it gets it.
			{Columns: []string{ColDomainVerified}},
			// An organization claims a domain once (named after the table's real
			// name, as domainMigration named it).
			{Name: p.formerName(TableDomain) + domainUniqueSuffix, Columns: []string{ColDomainOrgID, ColDomainName}},
		},
	}
}
