package referral

import "github.com/ubgo/auth"

// referralCodeTable is auth_referral_codes: one row is one user's referral
// code, keyed by the user, and when it was made.
func referralCodeTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableCode,
		Type:  "AuthReferralCode",
		Was:   formerTableNameCode,
		ID:    ColCodeUserID,
		Columns: []auth.SchemaColumn{
			{Name: ColCode, Type: auth.ColumnKey},
			{Name: ColCodeCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// A code a sign-up brings names exactly one referrer.
			{Columns: []string{ColCode}},
		},
	}
}
