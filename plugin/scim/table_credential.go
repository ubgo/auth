package scim

import "github.com/ubgo/auth"

// credentialTable is auth_scim_credentials: one row is one bearer credential
// of a managed connection, stored as its keyed digest, with its status,
// scopes and expiry, who made and revoked it and when, and its last use.
func credentialTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableCredential,
		Type:       "AuthScimCredential",
		Was:        formerTableNameCredential,
		PrimaryKey: []string{ColID},
		Columns: []auth.SchemaColumn{
			{Name: ColID, Type: auth.ColumnKey},
			{Name: ColConnectionID, Type: auth.ColumnKey},
			{Name: ColDigest, Type: auth.ColumnHash},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColScopes, Type: auth.ColumnShortText},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColCreatedBy, Type: auth.ColumnKey},
			{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColRevokedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColRevokedBy, Type: auth.ColumnKey, Nullable: true},
		},
	}
}
