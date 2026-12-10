package emailchallenge

import "github.com/ubgo/auth"

// challengeTable is auth_email_challenges: one row is one open sign-in
// challenge for an identifier (kind:value), with the hashes of its approval
// link and of the asking browser's poll token, its status, the context shown
// on the approval page and its expiry; deleted when completed, swept when
// expired.
func challengeTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableChallenge,
		Type:  "AuthEmailChallenge",
		Was:   formerTableNameChallenge,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColIdentifier, Type: auth.ColumnLong},
			{Name: ColApprovalHash, Type: auth.ColumnHash},
			{Name: ColBindingHash, Type: auth.ColumnHash},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColName, Type: auth.ColumnShortText},
			{Name: ColScope, Type: auth.ColumnShortText},
			{Name: ColIP, Type: auth.ColumnShortText},
			{Name: ColUserAgent, Type: auth.ColumnLong},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColApprovedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// An approval link finds exactly one challenge.
			{Columns: []string{ColApprovalHash}},
			// A poll token finds exactly one challenge.
			{Columns: []string{ColBindingHash}},
		},
	}
}
