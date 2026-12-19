package apikey

import (
	"strings"

	"github.com/ubgo/auth"
)

// keyTable is auth_api_keys: one row is one API key of a user (or of an
// organization), stored as its hash with a short hint and prefix, with its
// name, scopes, permissions and metadata, its lifetime and last use, its
// per-key rate limit and usage budget with their refill, the key
// configuration it was made under, the networks it may be used from and the
// address of its last recorded use.
func keyTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableKey,
		Type:  "AuthApiKey",
		Was:   formerTableNameKey,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColName, Type: auth.ColumnShortText},
			{Name: ColHint, Type: auth.ColumnKey},
			{Name: ColKeyHash, Type: auth.ColumnHash},
			{Name: ColScopes, Type: auth.ColumnLong},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColDisabledAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColMetadata, Type: auth.ColumnLong, Nullable: true},
			{Name: ColRateMax, Type: auth.ColumnInt, Default: "0"},
			{Name: ColRateWindow, Type: auth.ColumnInt, Default: "0"},
			{Name: ColRateCount, Type: auth.ColumnInt, Default: "0"},
			{Name: ColRateWindowStart, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColRemaining, Type: auth.ColumnInt, Nullable: true},
			{Name: ColRefillAmount, Type: auth.ColumnInt, Default: "0"},
			{Name: ColRefillInterval, Type: auth.ColumnInt, Default: "0"},
			{Name: ColLastRefillAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColConfigID, Type: auth.ColumnKey, Default: "'" + DefaultConfig + "'"},
			{Name: ColPrefix, Type: auth.ColumnKey, Nullable: true},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColOrganizationID, Type: auth.ColumnID, Nullable: true},
			{Name: ColPermissions, Type: auth.ColumnLong, Nullable: true},
			// Doc, not Long: a fifth VARCHAR(4096) in utf8mb4 passed MySQL's
			// 65535-byte row limit, and 100 IPv6 ranges do not fit 4096
			// characters. The three Long columns above stay as the numbered
			// releases made them, which adoption requires.
			{Name: ColAllowedCIDRs, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColLastUsedIP, Type: auth.ColumnShortText, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// A presented key's hash finds exactly one key.
			{Columns: []string{ColKeyHash}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's keys (the key list, DeleteUser).
			{Name: strings.TrimPrefix(keyUserIndexSuffix, "_"), Columns: []string{ColUserID}},
			// The keys of one key configuration.
			{Name: strings.TrimPrefix(keyConfigIndexSuffix, "_"), Columns: []string{ColConfigID}},
			// An organization's keys.
			{Name: strings.TrimPrefix(keyOrgIndexSuffix, "_"), Columns: []string{ColOrganizationID}},
		},
	}
}
