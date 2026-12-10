package oauthprovider

import "github.com/ubgo/auth"

// clientResourceTable is auth_oauth_client_resources: one row says one client
// may ask for one resource, with when it was allowed and its metadata.
func clientResourceTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableClientResource,
		Type:       "AuthOauthClientResource",
		Was:        formerTableNameClientResource,
		PrimaryKey: []string{ColClientID, ColResourceID},
		Columns: []auth.SchemaColumn{
			{Name: ColClientID, Type: auth.ColumnKey},
			{Name: ColResourceID, Type: auth.ColumnKey},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColMetadata, Type: auth.ColumnDoc, Nullable: true},
		},
	}
}
