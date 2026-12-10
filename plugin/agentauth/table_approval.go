package agentauth

import (
	"strings"

	"github.com/ubgo/auth"
)

// approvalTable is auth_agent_approvals: one row is one pending approval
// request of an agent (device authorization or CIBA): the capabilities (or
// the claim) it asks for, the user and host, the user code's hash, the login
// hint and binding message, the polling interval, its status and its expiry.
func approvalTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableApproval,
		Type:  "AuthAgentApproval",
		Was:   formerTableNameApproval,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColMethod, Type: auth.ColumnKey},
			{Name: ColAgentID, Type: auth.ColumnID},
			{Name: ColHostID, Type: auth.ColumnID, Nullable: true},
			{Name: ColUserID, Type: auth.ColumnID, Nullable: true},
			{Name: ColCapabilities, Type: auth.ColumnDoc},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColUserCodeHash, Type: auth.ColumnHash, Nullable: true},
			{Name: ColLoginHint, Type: auth.ColumnShortText, Nullable: true},
			{Name: ColBindingMessage, Type: auth.ColumnLong, Nullable: true},
			{Name: ColInterval, Type: auth.ColumnInt},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			{Name: ColKind, Type: auth.ColumnKey, Nullable: true},
		},
		Indexes: []auth.SchemaIndex{
			// An agent's requests.
			{Name: strings.TrimPrefix(idxAgent, "_"), Columns: []string{ColAgentID}},
			// The requests waiting for a user.
			{Name: strings.TrimPrefix(idxUser, "_"), Columns: []string{ColUserID}},
		},
	}
}
