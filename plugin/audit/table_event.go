package audit

import (
	"strings"

	"github.com/ubgo/auth"
)

// eventTable is audit_events: one row is one audited operation, when it ran,
// which operation and plugin over which transport, whether it succeeded and
// with which error code, who did it to whom (actor, session, subject,
// impersonator), from where, in which organization, at which severity, for
// which OAuth client and resources, and who acted when that was no user of
// the app (actor_name).
func eventTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableEvent,
		Type:  "AuditEvent",
		Was:   formerTableNameEvent,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColAt, Type: auth.ColumnTimestamp},
			{Name: ColOp, Type: auth.ColumnKey},
			{Name: ColPlugin, Type: auth.ColumnKey},
			{Name: ColTransport, Type: auth.ColumnKey},
			{Name: ColOK, Type: auth.ColumnBool},
			{Name: ColCode, Type: auth.ColumnKey},
			{Name: ColActorID, Type: auth.ColumnKey},
			{Name: ColSessionID, Type: auth.ColumnKey},
			{Name: ColSubjectID, Type: auth.ColumnKey},
			{Name: ColImpersonatorID, Type: auth.ColumnKey},
			{Name: ColIdentifier, Type: auth.ColumnText},
			{Name: ColIP, Type: auth.ColumnKey},
			{Name: ColUserAgent, Type: auth.ColumnLong},
			{Name: ColOrgID, Type: auth.ColumnKey, Default: "''"},
			{Name: ColSeverity, Type: auth.ColumnKey, Default: "'info'"},
			{Name: ColClientID, Type: auth.ColumnKey, Default: "''"},
			{Name: ColResources, Type: auth.ColumnLong, Default: "''"},
			{Name: ColActorName, Type: auth.ColumnText, Default: "''"},
		},
		Indexes: []auth.SchemaIndex{
			// What did this user do, newest first.
			{Name: strings.TrimPrefix(actorIndexSuffix, "_"), Columns: []string{ColActorID, ColAt}},
			// What was done to this user, newest first.
			{Name: strings.TrimPrefix(subjectIndexSuffix, "_"), Columns: []string{ColSubjectID, ColAt}},
			// An organization's history, newest first.
			{Name: strings.TrimPrefix(orgIndexSuffix, "_"), Columns: []string{ColOrgID, ColAt}},
			// The events of one severity, newest first.
			{Name: strings.TrimPrefix(severityIndexSuffix, "_"), Columns: []string{ColSeverity, ColAt}},
		},
	}
}
