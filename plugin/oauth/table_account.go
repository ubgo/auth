package oauth

import (
	"strings"

	"github.com/ubgo/auth"
)

// accountTable is auth_accounts: one row is one provider account (a provider
// and its subject) linked to a user, with the email the provider gave and,
// under StoreTokens, the sealed tokens, their expiry and scope.
func accountTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableAccount,
		Type:  "AuthAccount",
		Was:   formerTableNameAccount,
		ID:    ColAccountID,
		Columns: []auth.SchemaColumn{
			{Name: ColAccountUserID, Type: auth.ColumnID},
			{Name: ColAccountProvider, Type: auth.ColumnKey},
			{Name: ColAccountSubject, Type: auth.ColumnKey},
			{Name: ColAccountEmail, Type: auth.ColumnText, Default: "''"},
			{Name: ColAccountCreated, Type: auth.ColumnTimestamp},
			{Name: ColAccountAccess, Type: auth.ColumnLong, Default: "''"},
			{Name: ColAccountRefresh, Type: auth.ColumnLong, Default: "''"},
			{Name: ColAccountExpires, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColAccountIDToken, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColAccountScope, Type: auth.ColumnLong, Default: "''"},
			{Name: ColAccountRefreshExpires, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColAccountRefreshParams, Type: auth.ColumnDoc, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// One provider account belongs to one user.
			{Columns: []string{ColAccountProvider, ColAccountSubject}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's linked accounts and the last-way-in count.
			{Name: strings.TrimPrefix(accountUserIndexSuffix, "_"), Columns: []string{ColAccountUserID}},
		},
	}
}
