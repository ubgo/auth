package organization

import (
	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
)

// inviteTable is auth_org_invites: one row is one invitation to join an
// organization, addressed to an identifier (its kind and value; the email
// column for invitations made before InviteBy), with the role and team it
// grants, who invited, its status and its expiry.
func (p *Plugin) inviteTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableInvite,
		Type:  "AuthOrgInvite",
		Was:   formerTableNameInvite,
		ID:    ColInviteID,
		// The WithFields columns of this table follow its own.
		Columns: append([]auth.SchemaColumn{
			{Name: ColInviteOrgID, Type: auth.ColumnID},
			{Name: ColInviteEmail, Type: auth.ColumnText},
			{Name: ColInviteRole, Type: auth.ColumnKey},
			{Name: ColInviteInvitedBy, Type: auth.ColumnID},
			{Name: ColInviteExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColInviteAccepted, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColInviteCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColInviteStatus, Type: auth.ColumnKey, Default: "'" + string(StatusPending) + "'"},
			{Name: ColInviteTeamID, Type: auth.ColumnID, Nullable: true},
			{Name: ColInviteKind, Type: auth.ColumnKey, Default: "'" + string(email.KindEmail) + "'"},
			{Name: ColInviteIdentifier, Type: auth.ColumnText, Default: "''"},
		}, p.invitationFields().columns()...),
	}
}
