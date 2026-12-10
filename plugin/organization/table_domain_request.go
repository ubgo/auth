package organization

import "github.com/ubgo/auth"

// domainRequestTable is auth_org_domain_requests, declared under Domains: one
// row is one user's request to join an organization through a verified
// domain, its status, and when and by whom it was decided.
func (p *Plugin) domainRequestTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableDomainRequest,
		Type:  "AuthOrgDomainRequest",
		Was:   formerTableNameDomainRequest,
		ID:    ColRequestID,
		Columns: []auth.SchemaColumn{
			{Name: ColRequestOrgID, Type: auth.ColumnID},
			{Name: ColRequestUserID, Type: auth.ColumnID},
			{Name: ColRequestDomainID, Type: auth.ColumnID},
			{Name: ColRequestStatus, Type: auth.ColumnKey},
			{Name: ColRequestCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColRequestDecidedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColRequestDecidedBy, Type: auth.ColumnID, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// A user has one request per organization (named after the table's real
			// name, as domainMigration named it).
			{Name: p.formerName(TableDomainRequest) + requestUniqueSuffix, Columns: []string{ColRequestOrgID, ColRequestUserID}},
		},
	}
}
