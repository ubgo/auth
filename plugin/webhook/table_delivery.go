package webhook

import (
	"strings"

	"github.com/ubgo/auth"
)

// deliveryTable is webhook_deliveries: one row is one message to one endpoint,
// its event type and payload, its status, how many attempts it took, when
// the next one is due, the last response status and error, and when it
// finished.
func deliveryTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TableDelivery,
		Type:  "WebhookDelivery",
		Was:   formerTableNameDelivery,
		ID:    ColID,
		Columns: []auth.SchemaColumn{
			{Name: ColMessageID, Type: auth.ColumnKey},
			{Name: ColEndpointID, Type: auth.ColumnID},
			{Name: ColEventType, Type: auth.ColumnKey},
			{Name: ColPayload, Type: auth.ColumnDoc},
			{Name: ColStatus, Type: auth.ColumnKey},
			{Name: ColAttempts, Type: auth.ColumnInt},
			{Name: ColNextAttempt, Type: auth.ColumnTimestamp},
			{Name: ColLastStatus, Type: auth.ColumnInt},
			{Name: ColLastError, Type: auth.ColumnLong},
			{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			{Name: ColFinishedAt, Type: auth.ColumnTimestamp, Nullable: true},
		},
		Indexes: []auth.SchemaIndex{
			// What is due to be sent: pending deliveries by next attempt.
			{Name: strings.TrimPrefix(dueIndexSuffix, "_"), Columns: []string{ColStatus, ColNextAttempt}},
			// One endpoint's delivery history, newest first.
			{Name: strings.TrimPrefix(endpointIndexSuffix, "_"), Columns: []string{ColEndpointID, ColCreatedAt}},
		},
	}
}
