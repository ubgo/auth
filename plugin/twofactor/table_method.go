package twofactor

import "github.com/ubgo/auth"

// methodTable is auth_two_factor_methods: one row is one further code factor
// of a user, one per method, carrying the primary row's facts (secret,
// issuer, last step, confirmation) without the lockout, which stays on the
// primary row in auth_two_factors.
func methodTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableMethod,
		Type:       "AuthTwoFactorMethod",
		Was:        formerTableNameMethod,
		PrimaryKey: []string{ColUserID, ColMethod},
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColMethod, Type: auth.ColumnKey},
			{Name: ColSecret, Type: auth.ColumnShortText},
			{Name: ColIssuer, Type: auth.ColumnShortText},
			{Name: ColLastStep, Type: auth.ColumnInt, Default: "0"},
			{Name: ColConfirmedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
	}
}
