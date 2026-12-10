package deviceauth

import "github.com/ubgo/auth"

// codeTable is auth_device_codes: one row is one device authorization (RFC
// 8628): the hashes of its device code and user code, the client and scope
// that asked, its status and the user who approved it, its expiry and
// polling pace, and the Grant and RFC 8707 resource it was issued through.
func codeTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableCode,
		Type:  "AuthDeviceCode",
		Was:   formerTableNameCode,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColDeviceCodeHash, Type: auth.ColumnHash},
			{Name: ColUserCodeHash, Type: auth.ColumnHash},
			{Name: ColUserID, Type: auth.ColumnID, Nullable: true},
			{Name: ColClientID, Type: auth.ColumnKey},
			{Name: ColScope, Type: auth.ColumnLong},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColLastPolledAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColPollingInterval, Type: auth.ColumnInt},
			{Name: ColGrant, Type: auth.ColumnKey, Nullable: true},
			{Name: ColResource, Type: auth.ColumnLong, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// The device's poll: a device code finds exactly one row.
			{Columns: []string{ColDeviceCodeHash}},
			// The approval page: a typed user code finds exactly one row.
			{Columns: []string{ColUserCodeHash}},
		},
	}
}
