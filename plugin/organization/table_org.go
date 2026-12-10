package organization

import "github.com/ubgo/auth"

// orgTable is auth_orgs: one row is one organization, its slug, name, logo
// and metadata, and when it was made.
func (p *Plugin) orgTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableOrg,
		Type:  "AuthOrg",
		Was:   formerTableNameOrg,
		ID:    ColOrgID,
		// The WithFields columns of this table follow its own.
		Columns: append([]auth.SchemaColumn{
			{Name: ColOrgSlug, Type: auth.ColumnKey},
			{Name: ColOrgName, Type: auth.ColumnShortText},
			{Name: ColOrgCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColOrgLogo, Type: auth.ColumnLong, Nullable: true},
			{Name: ColOrgMetadata, Type: auth.ColumnDoc, Nullable: true},
		}, p.orgFields().columns()...),
		Uniques: []auth.SchemaUnique{
			// A slug names exactly one organization.
			{Columns: []string{ColOrgSlug}},
		},
	}
}
