package oauthprovider

import "github.com/ubgo/auth"

// lockTable is auth_oauth_locks: one row is one lock the plugin takes inside
// a request's transaction (today the registration budget's), with when it was
// last taken.
func lockTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableLock,
		Type:       "AuthOauthLock",
		Was:        formerTableNameLock,
		PrimaryKey: []string{ColID},
		Columns: []auth.SchemaColumn{
			{Name: ColID, Type: auth.ColumnKey},
			{Name: ColTakenAt, Type: auth.ColumnTimestamp, Nullable: true},
		},
	}
}
