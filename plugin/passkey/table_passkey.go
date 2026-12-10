package passkey

import (
	"strings"

	"github.com/ubgo/auth"
)

// passkeyTable is auth_passkeys: one row is one passkey (a WebAuthn
// credential that signs a user in), its credential id and the stored
// credential, the name the user gave it, and when it was made and last used.
func passkeyTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TablePasskey,
		Type:  "AuthPasskey",
		Was:   formerTableNamePasskey,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColCredentialID, Type: auth.ColumnBytes},
			{Name: ColCredential, Type: auth.ColumnDoc},
			{Name: ColName, Type: auth.ColumnShortText},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// A credential id presented by the authenticator finds exactly
			// one key.
			{Columns: []string{ColCredentialID}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's keys (the list, the allowed credentials, DeleteUser).
			{Name: strings.TrimPrefix(indexUserSuffix, "_"), Columns: []string{ColUserID}},
		},
	}
}
