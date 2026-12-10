package agentauth

import (
	"strings"

	"github.com/ubgo/auth"
)

// grantTable is auth_agent_grants: one row is one capability granted to (or
// denied for) an agent, with its constraint object, who granted or denied it
// and why, its status and its expiry.
func grantTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableGrant,
		Type:  "AuthAgentGrant",
		Was:   formerTableNameGrant,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColAgentID, Type: auth.ColumnID},
			{Name: ColCapability, Type: auth.ColumnText},
			{Name: ColConstraints, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColGrantedBy, Type: auth.ColumnID, Nullable: true},
			{Name: ColDeniedBy, Type: auth.ColumnID, Nullable: true},
			{Name: ColReason, Type: auth.ColumnLong, Nullable: true},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
		},
		Indexes: []auth.SchemaIndex{
			// An agent's grants (every authorization check).
			{Name: strings.TrimPrefix(idxAgent, "_"), Columns: []string{ColAgentID}},
			// The grants a user made (DeleteUser).
			{Name: strings.TrimPrefix(idxUser, "_"), Columns: []string{ColGrantedBy}},
		},
	}
}
