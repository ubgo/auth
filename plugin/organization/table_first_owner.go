package organization

import "github.com/ubgo/auth"

// firstOwnerTable is auth_org_first_owners, declared under FirstOwners: one
// row is one address EnsureOwners brought in, the user it became and when;
// kept when that user is deleted, which is the point.
func firstOwnerTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableFirstOwner,
		Type:       "AuthOrgFirstOwner",
		Was:        formerTableNameFirstOwner,
		PrimaryKey: []string{ColFirstOwnerAddress},
		Columns: []auth.SchemaColumn{
			{Name: ColFirstOwnerAddress, Type: auth.ColumnText},
			{Name: ColFirstOwnerUserID, Type: auth.ColumnID},
			{Name: ColFirstOwnerAt, Type: auth.ColumnTimestamp},
		},
	}
}
