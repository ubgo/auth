package sso

import (
	"strings"

	"github.com/ubgo/auth"
)

// accountTable is auth_sso_accounts: one row is one identity at an SSO
// provider (its issuer and subject) linked to a user, with the email it
// arrived with.
func accountTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableAccount,
		Type:  "AuthSsoAccount",
		Was:   formerTableNameAccount,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColProviderID, Type: auth.ColumnKey},
			{Name: ColIssuer, Type: auth.ColumnLong},
			{Name: ColSubject, Type: auth.ColumnKey},
			{Name: ColEmail, Type: auth.ColumnText, Default: sqlEmpty},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// One provider identity belongs to one user.
			{Columns: []string{ColProviderID, ColSubject}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's SSO identities (DeleteUser).
			{Name: strings.TrimPrefix(accountUserIndex, "_"), Columns: []string{ColUserID}},
		},
	}
}
