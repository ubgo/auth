package auth

// rateLimitTable is auth_rate_limits: one row is one rate-limit counter of
// the database rate store (WithDBRateStore), the hits one key (hashed) made
// in its current window and when that window ends. Declared whether or not
// the option is on (coreTables).
func (a *Auth) rateLimitTable(t SQLTypes) tableDef {
	return tableDef{
		t:   a.realTable(TableRateLimit),
		was: a.FormerTableName(TableRateLimit),
		pk:  []string{colRateKeyHash},
		cols: []columnDef{
			column(t, colRateKeyHash, ColumnHash, notNull),
			column(t, colRateHits, ColumnInt, notNull),
			column(t, colRateExpiresAt, ColumnTimestamp, notNull),
		},
	}
}
