package passkey

import (
	"strings"

	"github.com/ubgo/auth"
)

// securityKeyTable is auth_passkey_security_keys: one row is one security
// key (a WebAuthn credential used only as a second factor, never to sign in),
// in the same shape as auth_passkeys: its credential id and the stored
// credential, its name, and when it was made and last used.
func securityKeyTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableSecurityKey,
		Type:  "AuthPasskeySecurityKey",
		Was:   formerTableNameSecurityKey,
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
			{Name: strings.TrimPrefix(indexSecurityKeyUserSuffix, "_"), Columns: []string{ColUserID}},
		},
	}
}
