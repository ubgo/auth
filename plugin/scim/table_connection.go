package scim

import "github.com/ubgo/auth"

// connectionTable is auth_scim_connections: one row is one connection that
// ever authenticated (static, verified and managed alike), so it can be
// decommissioned and its provisioning domain cannot change under it: whether
// it is managed, its status, the request that created it, who made it, and
// the progress of its decommissioning (when it started and ended, its cursor,
// the users reconciled and the batches run).
func connectionTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableConnection,
		Type:       "AuthScimConnection",
		Was:        formerTableNameConnection,
		PrimaryKey: []string{ColID},
		Columns: []auth.SchemaColumn{
			{Name: ColID, Type: auth.ColumnKey},
			{Name: ColProvisioningDomain, Type: auth.ColumnKey},
			{Name: ColManaged, Type: auth.ColumnBool},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColCreationRequestID, Type: auth.ColumnKey, Nullable: true},
			{Name: ColCreatedBy, Type: auth.ColumnKey},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColDecomStartedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColDecommissionedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColDecomCursor, Type: auth.ColumnKey},
			{Name: ColReconciledUsers, Type: auth.ColumnInt},
			{Name: ColBatches, Type: auth.ColumnInt},
		},
		Uniques: []auth.SchemaUnique{
			// A creation request makes at most one connection (a retried
			// create finds it).
			{Columns: []string{ColCreationRequestID}},
		},
	}
}
