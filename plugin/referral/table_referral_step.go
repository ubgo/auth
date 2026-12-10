package referral

import "github.com/ubgo/auth"

// referralStepTable is auth_referral_steps: one row is one required step a
// referral recorded (sign-up, or one of the app's own steps), with its
// metadata and when it was completed; the key records each step once.
func referralStepTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableStep,
		Type:       "AuthReferralStep",
		Was:        formerTableNameStep,
		PrimaryKey: []string{ColStepReferral, ColStep},
		Columns: []auth.SchemaColumn{
			{Name: ColStepReferral, Type: auth.ColumnID},
			{Name: ColStep, Type: auth.ColumnKey},
			{Name: ColStepMeta, Type: auth.ColumnLong},
			{Name: ColStepAt, Type: auth.ColumnTimestamp},
		},
	}
}
