package invite

import "github.com/ubgo/auth"

// inviteUseTable is auth_invite_uses: one row is one use of an invitation,
// the user who signed up with it and when; the key keeps one user from
// spending one invitation twice.
func inviteUseTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableUse,
		Type:       "AuthInviteUse",
		Was:        formerTableNameUse,
		PrimaryKey: []string{ColUseInvite, ColUseUser},
		Columns: []auth.SchemaColumn{
			{Name: ColUseInvite, Type: auth.ColumnID},
			{Name: ColUseUser, Type: auth.ColumnID},
			{Name: ColUseAt, Type: auth.ColumnTimestamp},
		},
	}
}
