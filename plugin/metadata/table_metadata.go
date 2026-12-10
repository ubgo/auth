package metadata

import "github.com/ubgo/auth"

// metadataTable is auth_user_metadata: one row is one user's three metadata
// documents (public, private and unsafe JSON), keyed by the user, for every
// user whose metadata was ever written, with when it last changed.
func metadataTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableMetadata,
		Type:       "AuthUserMetadata",
		PrimaryKey: []string{ColUserID},
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColPublic, Type: auth.ColumnDoc},
			{Name: ColPrivate, Type: auth.ColumnDoc},
			{Name: ColUnsafe, Type: auth.ColumnDoc},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
		},
	}
}
