package auth

// deliveryOutboxTable is auth_delivery_outboxes: one row is one message
// waiting to be delivered (WithDeliveryOutbox), its payload, how many
// attempts failed and when the next one is due. Declared whether or not the
// option is on (coreTables).
func (a *Auth) deliveryOutboxTable(t SQLTypes) tableDef {
	return tableDef{
		t:   a.realTable(TableDeliveryOutbox),
		was: a.FormerTableName(TableDeliveryOutbox),
		pk:  []string{colOutboxID},
		cols: []columnDef{
			column(t, colOutboxID, ColumnID, notNull),
			column(t, colOutboxPayload, ColumnDoc, notNull),
			column(t, colOutboxAttempts, ColumnInt, notNull),
			column(t, colOutboxNextAttemptAt, ColumnTimestamp, notNull),
			column(t, colOutboxCreatedAt, ColumnTimestamp, notNull),
		},
	}
}
