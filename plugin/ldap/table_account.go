package ldap

import (
	"strings"

	"github.com/ubgo/auth"
)

// accountTable is auth_ldap_accounts: one row is one directory account linked
// to a user, by the entry's stable id (the subject), with its DN as last
// seen and when it was linked and last used.
func accountTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableAccount,
		Type:  "AuthLdapAccount",
		Was:   formerTableNameAccount,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColSubject, Type: auth.ColumnKey},
			{Name: ColDN, Type: auth.ColumnLong},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColLastUsed, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// One directory account belongs to one user.
			{Columns: []string{ColSubject}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's directory accounts (DeleteUser).
			{Name: strings.TrimPrefix(indexUserSuffix, "_"), Columns: []string{ColUserID}},
		},
	}
}
