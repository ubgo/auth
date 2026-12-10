package twofactor

import (
	"strings"

	"github.com/ubgo/auth"
)

// deviceTable is auth_two_factor_devices: one row is one trusted device of a
// user, which skips the second factor until it expires, stored as its token
// hash, with the User-Agent it was trusted from (bounded) and its last use.
func deviceTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableDevice,
		Type:  "AuthTwoFactorDevice",
		Was:   formerTableNameDevice,
		ID:    ColDeviceID,
		Columns: []auth.SchemaColumn{
			{Name: ColDeviceUser, Type: auth.ColumnID},
			{Name: ColDeviceTokenHash, Type: auth.ColumnHash},
			{Name: ColDeviceUserAgent, Type: auth.ColumnShortText},
			{Name: ColDeviceCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColDeviceExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColDeviceLastUsed, Type: auth.ColumnTimestamp, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// Sign-in: a device token's hash finds exactly one device.
			{Columns: []string{ColDeviceTokenHash}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's trusted devices (the list).
			{Name: strings.TrimPrefix(indexDeviceUserSuffix, "_"), Columns: []string{ColDeviceUser}},
		},
	}
}
