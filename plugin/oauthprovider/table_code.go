package oauthprovider

import (
	"strings"

	"github.com/ubgo/auth"
)

// codeTable is auth_oauth_codes: one row is one authorization code, stored
// as its hash, issued to a client for a user and session: its redirect URI,
// scopes, PKCE challenge and nonce, when the user authenticated, its expiry
// and when it was spent, its resource, the claims userinfo returns, its DPoP
// key thumbprint and its certificate reference.
func codeTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableCode,
		Type:  "AuthOauthCode",
		Was:   formerTableNameCode,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColCodeHash, Type: auth.ColumnHash},
			{Name: ColClientID, Type: auth.ColumnKey},
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColSessionID, Type: auth.ColumnID},
			{Name: ColRedirectURI, Type: auth.ColumnDoc},
			{Name: ColScopes, Type: auth.ColumnDoc},
			{Name: ColChallenge, Type: auth.ColumnKey, Nullable: true},
			{Name: ColChallengeMethod, Type: auth.ColumnKey, Nullable: true},
			{Name: ColNonce, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColAuthTime, Type: auth.ColumnTimestamp},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColConsumedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			// 0002, 0004, 0006, 0012
			{Name: ColResource, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColUserInfoClaims, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColDPoPJKT, Type: auth.ColumnKey, Nullable: true},
			{Name: ColReferenceID, Type: auth.ColumnKey, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// A presented code finds exactly one row.
			{Columns: []string{ColCodeHash}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's codes (DeleteUser).
			{Name: strings.TrimPrefix(idxCodeUser, "_"), Columns: []string{ColUserID}},
		},
	}
}
