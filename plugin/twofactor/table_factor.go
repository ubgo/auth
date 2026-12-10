package twofactor

import "github.com/ubgo/auth"

// factorTable is auth_two_factors: one row is one user's primary second
// factor, keyed by the user: its method and secret, created unconfirmed by
// enroll and confirmed by confirm, the last time step it accepted (so a code
// is never accepted twice), and the failure count and lockout that guard it.
func factorTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableFactor,
		Type:       "AuthTwoFactor",
		Was:        formerTableNameFactor,
		PrimaryKey: []string{ColUserID},
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColSecret, Type: auth.ColumnShortText},
			{Name: ColConfirmedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColLastStep, Type: auth.ColumnInt, Default: "0"},
			{Name: ColFailures, Type: auth.ColumnInt, Default: "0"},
			{Name: ColLockedUntil, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColMethod, Type: auth.ColumnShortText, Default: "'totp'"},
			{Name: ColIssuer, Type: auth.ColumnShortText, Default: "''"},
		},
	}
}
