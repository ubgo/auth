package sessiondata

import (
	"strings"

	"github.com/ubgo/auth"
)

// dataTable is auth_session_data: one row is the server-side data document
// of one session, keyed by the session, with its user and the session's
// expiry, so it is swept with the session.
func dataTable() auth.TableSchema {
	return auth.TableSchema{
		Table:      TableData,
		Type:       "AuthSessionData",
		PrimaryKey: []string{ColSessionID},
		Columns: []auth.SchemaColumn{
			{Name: ColSessionID, Type: auth.ColumnID},
			{Name: ColUserID, Type: auth.ColumnID},
			{Name: ColData, Type: auth.ColumnDoc},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
		},
		Indexes: []auth.SchemaIndex{
			// A user's session data (DeleteUser).
			{Name: strings.TrimPrefix(indexUserSuffix, "_"), Columns: []string{ColUserID}},
		},
	}
}
