package oauthprovider

import (
	"strings"

	"github.com/ubgo/auth"
)

// tokenTable is auth_oauth_tokens: one row is one issued token pair, stored
// as the hashes of its access and refresh tokens, in a family of rotated
// pairs: its client, user and session, scopes and lifetimes, when it was
// rotated or revoked (the access token on its own too), its resource, the
// claims userinfo returns, its DPoP and certificate binding, its certificate
// reference, and the replay answer a retried refresh gets.
func tokenTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableToken,
		Type:  "AuthOauthToken",
		Was:   formerTableNameToken,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColAccessHash, Type: auth.ColumnHash},
			{Name: ColRefreshHash, Type: auth.ColumnHash, Nullable: true},
			{Name: ColFamilyID, Type: auth.ColumnID},
			{Name: ColClientID, Type: auth.ColumnKey},
			{Name: ColUserID, Type: auth.ColumnID, Nullable: true},
			{Name: ColSessionID, Type: auth.ColumnID, Nullable: true},
			{Name: ColScopes, Type: auth.ColumnDoc},
			{Name: ColAccessExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColRefreshExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColAuthTime, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColRotatedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColRevokedAt, Type: auth.ColumnTimestamp, Nullable: true},
			// 0002, 0004, 0006, 0012, 0014
			{Name: ColResource, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColUserInfoClaims, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColJKT, Type: auth.ColumnKey, Nullable: true},
			{Name: ColX5T, Type: auth.ColumnKey, Nullable: true},
			{Name: ColReferenceID, Type: auth.ColumnKey, Nullable: true},
			{Name: ColAccessRevokedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColReplay, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColReplayExpires, Type: auth.ColumnTimestamp, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// A presented access token finds exactly one row.
			{Columns: []string{ColAccessHash}},
			// A presented refresh token finds exactly one row.
			{Columns: []string{ColRefreshHash}},
		},
		Indexes: []auth.SchemaIndex{
			// A family's pairs (rotate, revoke the family on reuse).
			{Name: strings.TrimPrefix(idxTokenFamily, "_"), Columns: []string{ColFamilyID}},
			// A user's tokens (DeleteUser, revoke for a user).
			{Name: strings.TrimPrefix(idxTokenUser, "_"), Columns: []string{ColUserID}},
		},
	}
}
