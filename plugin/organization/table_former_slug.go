package organization

import (
	"strings"

	"github.com/ubgo/auth"
)

// formerSlugTable is auth_org_former_slugs, declared under KeepFormerSlugs:
// one row is one slug an organization was renamed away from, the
// organization and when the slug was retired.
func formerSlugTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableFormerSlug,
		Type:       "AuthOrgFormerSlug",
		Was:        formerTableNameFormerSlug,
		PrimaryKey: []string{ColFormerSlugSlug},
		Columns: []auth.SchemaColumn{
			{Name: ColFormerSlugSlug, Type: auth.ColumnKey},
			{Name: ColFormerSlugOrgID, Type: auth.ColumnID},
			{Name: ColFormerSlugRetiredAt, Type: auth.ColumnTimestamp},
		},
		Indexes: []auth.SchemaIndex{
			// An organization's former slugs (rename, delete).
			{Name: strings.TrimPrefix(formerSlugOrgIndexSuffix, "_"), Columns: []string{ColFormerSlugOrgID}},
		},
	}
}
