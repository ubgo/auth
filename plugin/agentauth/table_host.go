package agentauth

import (
	"strings"

	"github.com/ubgo/auth"
)

// hostTable is auth_agent_hosts: one row is one host, a runtime (an MCP
// client, a CLI, a desktop app) that holds a key and registers agents: its
// name and the user it belongs to, its capability budget, its public key (or
// JWKS URL) and key id, its status and lifetime, and its pending enrollment
// token's hash and expiry.
func hostTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableHost,
		Type:  "AuthAgentHost",
		Was:   formerTableNameHost,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColName, Type: auth.ColumnShortText, Nullable: true},
			{Name: ColUserID, Type: auth.ColumnID, Nullable: true},
			{Name: ColDefaultCapabilities, Type: auth.ColumnDoc},
			{Name: ColPublicKey, Type: auth.ColumnDoc},
			{Name: ColKid, Type: auth.ColumnKey},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColActivatedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			{Name: ColJWKSURL, Type: auth.ColumnLong, Nullable: true},
			{Name: ColEnrollmentHash, Type: auth.ColumnHash, Nullable: true},
			{Name: ColEnrollmentExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
		},
		Indexes: []auth.SchemaIndex{
			// A user's hosts (the list, DeleteUser).
			{Name: strings.TrimPrefix(idxUser, "_"), Columns: []string{ColUserID}},
			// A host JWT: the host by its key id.
			{Name: strings.TrimPrefix(idxKid, "_"), Columns: []string{ColKid}},
			// Enrollment: the host by its enrollment token's hash.
			{Name: strings.TrimPrefix(idxEnroll, "_"), Columns: []string{ColEnrollmentHash}},
		},
	}
}
