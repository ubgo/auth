package invite

import "github.com/ubgo/auth"

// inviteTable is auth_invites: one row is one invitation link, stored as its
// token hash, made by a user, optionally for one email address, with the
// role it grants, how many uses it allows and has had, its status and its
// expiry.
func inviteTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableInvite,
		Type:  "AuthInvite",
		Was:   formerTableNameInvite,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColTokenHash, Type: auth.ColumnHash},
			{Name: ColCreatedBy, Type: auth.ColumnID},
			{Name: ColEmail, Type: auth.ColumnText, Nullable: true},
			{Name: ColRole, Type: auth.ColumnShortText},
			{Name: ColMaxUses, Type: auth.ColumnInt},
			{Name: ColUses, Type: auth.ColumnInt},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
		},
		Uniques: []auth.SchemaUnique{
			// A presented invitation token finds exactly one invitation.
			{Columns: []string{ColTokenHash}},
		},
	}
}
