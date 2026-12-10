package organization

import (
	"strings"

	"github.com/ubgo/auth"
)

// activeTable is auth_org_actives: one row is one session's active
// organization and team, keyed by the session id rather than a column on
// auth_sessions, so it works with every session store, with the session's user
// and expiry.
func activeTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableActive,
		Type:  "AuthOrgActive",
		Was:   formerTableNameActive,
		ID:    ColActiveSessionID,
		Columns: []auth.SchemaColumn{
			{Name: ColActiveUserID, Type: auth.ColumnID},
			{Name: ColActiveOrgID, Type: auth.ColumnID, Nullable: true},
			{Name: ColActiveTeamID, Type: auth.ColumnID, Nullable: true},
			{Name: ColActiveExpiresAt, Type: auth.ColumnTimestamp},
		},
		Indexes: []auth.SchemaIndex{
			// A user's active selections (DeleteUser, leaving an
			// organization).
			{Name: strings.TrimPrefix(indexUserSuffix, "_"), Columns: []string{ColActiveUserID}},
		},
	}
}
