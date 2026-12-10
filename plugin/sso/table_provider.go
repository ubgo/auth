package sso

import "github.com/ubgo/auth"

// providerTable is auth_sso_providers: one row is one SSO identity provider
// an organization or a user registered, under its provider id: its issuer
// and email domain, its OIDC or SAML configuration, whether the domain is
// verified (and the pending verification token), and the WithProviderFields
// values.
func providerTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableProvider,
		Type:  "AuthSsoProvider",
		Was:   formerTableNameProvider,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColProviderID, Type: auth.ColumnKey},
			{Name: ColIssuer, Type: auth.ColumnLong},
			{Name: ColDomain, Type: auth.ColumnLong},
			{Name: ColOrganizationID, Type: auth.ColumnKey, Default: sqlEmpty},
			{Name: ColUserID, Type: auth.ColumnKey, Default: sqlEmpty},
			{Name: ColOIDCConfig, Type: auth.ColumnDoc},
			{Name: ColSAMLConfig, Type: auth.ColumnDoc},
			{Name: ColDomainVerified, Type: auth.ColumnBool, Default: sqlFalse},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			{Name: ColDomainToken, Type: auth.ColumnText, Default: sqlEmpty},
			{Name: ColDomainTokenExpires, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColFields, Type: auth.ColumnDoc, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// A provider id names exactly one provider (the sign-in URL).
			{Columns: []string{ColProviderID}},
		},
	}
}
