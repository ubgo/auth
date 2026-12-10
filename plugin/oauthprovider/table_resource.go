package oauthprovider

import "github.com/ubgo/auth"

// resourceTable is auth_oauth_resources: one row is one registered resource
// server, keyed by the hex SHA-256 of its identifier (a URL longer than an
// indexable key): its token policy (lifetimes, allowed scopes, custom claims,
// DPoP, signing algorithm and key), whether it is disabled, its metadata, and
// the version of its policy.
func resourceTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableResource,
		Type:       "AuthOauthResource",
		Was:        formerTableNameResource,
		PrimaryKey: []string{ColID},
		Columns: []auth.SchemaColumn{
			{Name: ColID, Type: auth.ColumnKey},
			{Name: ColIdentifier, Type: auth.ColumnDoc},
			{Name: ColName, Type: auth.ColumnShortText, Nullable: true},
			{Name: ColAccessTTL, Type: auth.ColumnInt, Nullable: true},
			{Name: ColRefreshTTL, Type: auth.ColumnInt, Nullable: true},
			{Name: ColAllowedScopes, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColCustomClaims, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColDPoPRequired, Type: auth.ColumnBool},
			{Name: ColDisabled, Type: auth.ColumnBool},
			{Name: ColMetadata, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			// 0011, 0014
			{Name: ColSigningAlg, Type: auth.ColumnKey, Nullable: true},
			{Name: ColSigningKeyID, Type: auth.ColumnKey, Nullable: true},
			{Name: ColPolicyVersion, Type: auth.ColumnInt, Default: sqlOne},
		},
	}
}
