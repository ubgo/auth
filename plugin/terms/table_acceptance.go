package terms

import "github.com/ubgo/auth"

// acceptanceTable is auth_terms_acceptances: one row is one acceptance of one
// terms version by a user, at one time; the whole row is the key, so the
// history keeps every acceptance, a version accepted again included.
func acceptanceTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableAcceptance,
		Type:       "AuthTermsAcceptance",
		Was:        formerTableNameAcceptance,
		PrimaryKey: []string{ColAcceptanceUserID, ColAcceptanceVer, ColAcceptanceAt},
		Columns: []auth.SchemaColumn{
			{Name: ColAcceptanceUserID, Type: auth.ColumnID},
			{Name: ColAcceptanceVer, Type: auth.ColumnShortText},
			{Name: ColAcceptanceAt, Type: auth.ColumnTimestamp},
		},
	}
}
