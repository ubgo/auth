package oauthprovider

import (
	"strings"

	"github.com/ubgo/auth"
)

// clientTable is auth_oauth_clients: one row is one OAuth client of the
// provider, keyed by its client_id: its secret (hashed, and sealed when
// encrypted storage is on), its name, redirect URIs, scopes, grant types and
// authentication method, its consent, PKCE and introspection rules, the user
// who owns it, its registration metadata (logout, back-channel, JWKS, CIMD,
// software statement), how it came to be (origin, registration source) and
// when it was last used. The comments in Columns name the numbered migration
// or generation that added the columns below them.
func clientTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableClient,
		Type:       "AuthOauthClient",
		Was:        formerTableNameClient,
		PrimaryKey: []string{ColID},
		Columns: []auth.SchemaColumn{
			{Name: ColID, Type: auth.ColumnKey},
			{Name: ColSecretHash, Type: auth.ColumnHash, Nullable: true},
			{Name: ColName, Type: auth.ColumnShortText},
			{Name: ColRedirectURIs, Type: auth.ColumnDoc},
			{Name: ColScopes, Type: auth.ColumnDoc},
			{Name: ColGrantTypes, Type: auth.ColumnDoc},
			{Name: ColAuthMethod, Type: auth.ColumnKey},
			{Name: ColSkipConsent, Type: auth.ColumnBool},
			{Name: ColRequirePKCE, Type: auth.ColumnBool},
			{Name: ColIntrospectAny, Type: auth.ColumnBool},
			{Name: ColUserID, Type: auth.ColumnID, Nullable: true},
			{Name: ColDisabledAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColClientURI, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColLogoURI, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColContacts, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColTosURI, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColPolicyURI, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			// 0002
			{Name: ColPostLogoutURIs, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColEndSession, Type: auth.ColumnBool, Default: sqlFalse},
			{Name: ColJWKS, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColDiscovery, Type: auth.ColumnKey, Nullable: true},
			{Name: ColFetchedAt, Type: auth.ColumnTimestamp, Nullable: true},
			// 0003, 0005, 0006
			{Name: ColSubjectType, Type: auth.ColumnKey, Nullable: true},
			{Name: ColBackchannelURI, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColBackchannelSession, Type: auth.ColumnBool, Default: sqlFalse},
			{Name: ColDPoPBound, Type: auth.ColumnBool, Default: sqlFalse},
			// 0008, 0009, 0010
			{Name: ColAppType, Type: auth.ColumnKey, Nullable: true},
			{Name: ColCCScopes, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColReferenceID, Type: auth.ColumnKey, Nullable: true},
			{Name: ColMetadata, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColSecretExpires, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCIMDExpires, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCIMDETag, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColCIMDLastMod, Type: auth.ColumnShortText, Nullable: true},
			{Name: ColSoftwareID, Type: auth.ColumnShortText, Nullable: true},
			{Name: ColSoftwareVersion, Type: auth.ColumnShortText, Nullable: true},
			{Name: ColSoftwareStatement, Type: auth.ColumnDoc, Nullable: true},
			// 0013, 0014
			{Name: ColJWKSURI, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColSecretEncrypted, Type: auth.ColumnDoc, Nullable: true},
			// generation 2: a row from before holds the origin that is
			// never swept or counted.
			{Name: ColOrigin, Type: auth.ColumnKey, Default: sqlOriginUnknown},
			{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
			// generation 3
			{Name: ColRegistrationSource, Type: auth.ColumnKey, Nullable: true},
		},
		Indexes: []auth.SchemaIndex{
			// A user's clients (the list, DeleteUser).
			{Name: strings.TrimPrefix(idxClientUser, "_"), Columns: []string{ColUserID}},
			// Unused clients by origin, oldest use first (the sweep, the
			// registration budget).
			{Name: strings.TrimPrefix(idxClientOrigin, "_"), Columns: []string{ColOrigin, ColLastUsedAt}},
			// The clients one registration source made
			// (MaxUnusedRegistrationsPerSource).
			{Name: strings.TrimPrefix(idxClientSource, "_"), Columns: []string{ColRegistrationSource}},
		},
	}
}
