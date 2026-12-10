package twofactor

import "github.com/ubgo/auth"

// recoveryTable is auth_two_factor_recoveries: one row is one single-use
// recovery code of a user, stored as its hash (and, under
// RecoveryCodeStorage(StoreEncrypted), sealed), with when it was used and
// its place in the set as it was handed out.
func recoveryTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableRecovery,
		Type:  "AuthTwoFactorRecovery",
		Was:   formerTableNameRecovery,
		ID:    ColRecoveryID,
		Columns: []auth.SchemaColumn{
			{Name: ColRecoveryUser, Type: auth.ColumnID},
			{Name: ColRecoveryHash, Type: auth.ColumnHash},
			{Name: ColRecoveryUsed, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColRecoverySealed, Type: auth.ColumnLong, Default: "''"},
			{Name: ColRecoverySeq, Type: auth.ColumnInt, Default: "0"},
		},
		Uniques: []auth.SchemaUnique{
			// A recovery code's hash finds exactly one code.
			{Columns: []string{ColRecoveryHash}},
		},
	}
}
