package password

import "github.com/ubgo/auth"

// passwordTable is auth_passwords: one row is one user's current password,
// as its encoded hash, keyed by the user, with when it was last set.
func passwordTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TablePassword,
		Type:       "AuthPassword",
		Was:        formerTableNamePassword,
		PrimaryKey: []string{ColUserID},
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColHash, Type: auth.ColumnShortText},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
		},
	}
}
