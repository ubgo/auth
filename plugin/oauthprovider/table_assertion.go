package oauthprovider

import "github.com/ubgo/auth"

// assertionTable is auth_oauth_assertions: one row is one spent
// private_key_jwt assertion id, kept until it expires, so one assertion
// authenticates once.
func assertionTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableAssertion,
		Type:       "AuthOauthAssertion",
		Was:        formerTableNameAssertion,
		PrimaryKey: []string{ColID},
		Columns: []auth.SchemaColumn{
			{Name: ColID, Type: auth.ColumnKey},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
		},
	}
}
