package oauthprovider

import "github.com/ubgo/auth"

// consentTable is auth_oauth_consents: one row is one user's consent to one
// client, the scopes, userinfo claims and resources granted, its certificate
// reference, and when it was given and last changed.
func (p *Plugin) consentTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableConsent,
		Type:  "AuthOauthConsent",
		Was:   formerTableNameConsent,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColClientID, Type: auth.ColumnKey},
			{Name: ColScopes, Type: auth.ColumnDoc},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			// 0004, 0012, 0014
			{Name: ColUserInfoClaims, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColReferenceID, Type: auth.ColumnKey, Nullable: true},
			{Name: ColResources, Type: auth.ColumnDoc, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// One consent per user and client (named after the table's real
			// name, as the numbered release named it).
			{Name: p.formerName(TableConsent) + idxConsentPair, Columns: []string{ColUserID, ColClientID}},
		},
	}
}
