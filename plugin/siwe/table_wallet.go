package siwe

import (
	"strings"

	"github.com/ubgo/auth"
)

// walletTable is auth_siwe_wallets: one row is one wallet address on one
// chain linked to a user, whether it is the user's primary wallet, and when
// it was linked and last used.
func (p *Plugin) walletTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableWallet,
		Type:  "AuthSiweWallet",
		Was:   formerTableNameWallet,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColAddress, Type: auth.ColumnKey},
			{Name: ColChainID, Type: auth.ColumnInt},
			{Name: ColPrimary, Type: auth.ColumnBool},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColLastUsed, Type: auth.ColumnTimestamp, Nullable: true},
		},
		Uniques: []auth.SchemaUnique{
			// One address on one chain belongs to one user (named, as the
			// numbered release named it, after the table's real name).
			{Name: p.formerName(TableWallet) + uniqueAddrSuffix, Columns: []string{ColAddress, ColChainID}},
		},
		Indexes: []auth.SchemaIndex{
			// A user's wallets (the list, DeleteUser).
			{Name: strings.TrimPrefix(indexUserSuffix, "_"), Columns: []string{ColUserID}},
		},
	}
}
