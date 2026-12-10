package referral

import "github.com/ubgo/auth"

// referralTable is auth_referrals: one row is one referral, who referred whom
// with which code, its status, and when it was made and completed.
func referralTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableReferral,
		Type:  "AuthReferral",
		Was:   formerTableNameReferral,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColReferrer, Type: auth.ColumnID},
			{Name: ColReferred, Type: auth.ColumnID},
			{Name: ColUsedCode, Type: auth.ColumnKey},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColCompletedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// A user is referred at most once.
			{Columns: []string{ColReferred}},
		},
	}
}
