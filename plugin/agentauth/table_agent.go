package agentauth

import (
	"strings"

	"github.com/ubgo/auth"
)

// agentTable is auth_agents: one row is one agent registered by a host, with
// its own public key (or JWKS URL) and key id, the user it acts for (none for
// an autonomous agent not yet claimed), its mode and status, its lifetime and
// last use, and its display metadata.
func agentTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableAgent,
		Type:  "AuthAgent",
		Was:   formerTableNameAgent,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColName, Type: auth.ColumnShortText},
			{Name: ColUserID, Type: auth.ColumnID, Nullable: true},
			{Name: ColHostID, Type: auth.ColumnID},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColMode, Type: auth.ColumnKey},
			{Name: ColPublicKey, Type: auth.ColumnDoc},
			{Name: ColKid, Type: auth.ColumnKey, Nullable: true},
			{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColActivatedAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColExpiresAt, Type: auth.ColumnTimestamp, Nullable: true},
			{Name: ColMetadata, Type: auth.ColumnDoc, Nullable: true},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColUpdatedAt, Type: auth.ColumnTimestamp},
			{Name: ColJWKSURL, Type: auth.ColumnLong, Nullable: true},
		},
		Indexes: []auth.SchemaIndex{
			// A user's agents (the list, DeleteUser).
			{Name: strings.TrimPrefix(idxUser, "_"), Columns: []string{ColUserID}},
			// A host's agents.
			{Name: strings.TrimPrefix(idxHost, "_"), Columns: []string{ColHostID}},
		},
	}
}
